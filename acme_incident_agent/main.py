"""Command-line runner for the Acme Shop Incident Triage Agent."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from typing import Any

from google.adk import Runner
from google.genai import types

from acme_incident_agent.agent import create_app
from acme_incident_agent.config import get_settings
from acme_incident_agent.memory.session_store import (
    create_memory_service,
    create_session_service,
)
from acme_incident_agent.observability.logging import configure_structured_logging
from acme_incident_agent.observability.tracing import configure_tracing
from acme_incident_agent.secrets import SecretProvider


async def run_triage_cli(
    alert: str,
    *,
    user_id: str = "sre-demo-user",
    auto_approve: bool = False,
    reject_hitl: bool = False,
) -> dict[str, Any]:
    """Execute an end-to-end triage run with persistent sessions and HITL resume."""
    settings = get_settings()
    configure_structured_logging(level=settings.log_level, stream=sys.stderr)
    configure_tracing(
        project_id=settings.google_cloud_project,
        enable_cloud_trace=settings.enable_cloud_trace,
        otlp_endpoint=settings.otel_exporter_otlp_endpoint,
    )

    secrets = SecretProvider(
        project_id=settings.google_cloud_project,
        use_secret_manager=settings.use_secret_manager,
    )
    secrets.bootstrap_genai_environment(
        secret_name=settings.gemini_api_key_secret_name,
        use_vertexai=settings.google_genai_use_vertexai,
    )

    bundle = create_app(settings, attach_llm_summarizer=False)
    session_service = create_session_service(settings)
    memory_service = create_memory_service(settings)
    runner = Runner(
        app=bundle.app,
        session_service=session_service,
        memory_service=memory_service,
    )
    session = await session_service.create_session(
        app_name=bundle.app.name,
        user_id=user_id,
    )

    msg = types.Content(role="user", parts=[types.Part(text=alert)])
    events = [
        event
        async for event in runner.run_async(
            user_id=user_id,
            session_id=session.id,
            new_message=msg,
        )
    ]

    # Check whether the workflow paused at the Human-in-the-Loop RequestInput gate.
    fc_events = [e for e in events if e.get_function_calls()]
    if fc_events:
        fc = fc_events[-1].get_function_calls()[0]
        if auto_approve:
            approved = True
            comment = "Approved via CLI --auto-approve flag."
        elif reject_hitl:
            approved = False
            comment = "Rejected via CLI --reject-hitl flag."
        else:
            prompt_msg = (fc.args or {}).get("message", "Approve high-stakes remediation?")
            sys.stderr.write(f"\n[HITL GATE] {prompt_msg}\nApprove? [y/N]: ")
            sys.stderr.flush()
            answer = sys.stdin.readline().strip().lower()
            approved = answer in {"y", "yes"}
            comment = "Interactive terminal approval decision."

        resume_payload = {
            "approved": approved,
            "approver_role": "oncall_sre",
            "comment": comment,
            "approval_token": "APPROVE-CLI12345" if approved else None,
        }
        resume_msg = types.Content(
            role="user",
            parts=[
                types.Part(
                    function_response=types.FunctionResponse(
                        id=fc.id,
                        name=fc.name,
                        response={"result": resume_payload},
                    )
                )
            ],
        )
        events.extend(
            [
                event
                async for event in runner.run_async(
                    user_id=user_id,
                    session_id=session.id,
                    new_message=resume_msg,
                )
            ]
        )

    await bundle.async_memory.flush()
    outputs = [e.output for e in events if e.output is not None]
    return outputs[-1] if isinstance(outputs[-1], dict) else {"result": outputs[-1]}


def cli() -> None:
    """Parse CLI arguments and print the final structured triage report as JSON."""
    parser = argparse.ArgumentParser(
        description="Run the synthetic Acme Shop Incident Triage ADK workflow."
    )
    parser.add_argument(
        "alert",
        help="Incident alert text (e.g., 'checkout-api throwing 503 errors with high latency')",
    )
    parser.add_argument(
        "--auto-approve",
        action="store_true",
        help="Automatically approve high-stakes HITL prompts (for scripted demos).",
    )
    parser.add_argument(
        "--reject-hitl",
        action="store_true",
        help="Automatically reject high-stakes HITL prompts.",
    )
    args = parser.parse_args()
    result = asyncio.run(
        run_triage_cli(
            args.alert,
            auto_approve=args.auto_approve,
            reject_hitl=args.reject_hitl,
        )
    )
    print(json.dumps(result, indent=2, default=str))


if __name__ == "__main__":
    cli()
