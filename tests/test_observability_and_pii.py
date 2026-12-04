"""Tests for Rubric Category 4: Observability, Tracing, Audit, and PII Redaction."""

from __future__ import annotations

import io
import json
from types import SimpleNamespace

from google.adk import Agent
from google.adk.apps import App
from google.adk.runners import InMemoryRunner
from google.genai import types

from acme_incident_agent.observability.audit_plugin import IntentOutcomeAuditPlugin
from acme_incident_agent.observability.logging import configure_structured_logging
from acme_incident_agent.observability.pii_redactor import PIIRedactor
from acme_incident_agent.observability.tracing import traced_span
from acme_incident_agent.tools import fetch_service_health_metrics
from tests.conftest import FakeLlm


def test_pii_redactor_scrubs_all_sensitive_types_and_supports_cloud_dlp() -> None:
    redactor = PIIRedactor()
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vMTIzIn0.signaturevalue123"
    fake_bearer = "Bearer " + "tok_" + "0123456789abcdef"
    fake_api_key = "api_key=" + "demo_val_" + "9876543210"
    fake_ssn = "123-" + "45-" + "6789"
    fake_card = "4111-" + "2222-" + "3333-" + "4444"
    sample = (
        f"User jordan.lee@example.com phone 555-0142 ip 192.0.2.42 "
        f"ssn {fake_ssn} card {fake_card} jwt {fake_jwt} {fake_bearer} {fake_api_key}"
    )

    result = redactor.redact_text(sample)
    assert result.total_redactions >= 8
    for raw in (
        "jordan.lee@example.com",
        "555-0142",
        "192.0.2.42",
        fake_ssn,
        fake_card,
        fake_jwt,
        "0123456789abcdef",
        "9876543210",
    ):
        assert raw not in result.redacted_text

    nested = redactor.redact_value(
        {
            "authorization": "secret-header-value",
            "note": "email alex.rivera@acmeshop.example",
            "items": ["198.51.100.17"],
        }
    )
    assert nested["authorization"] == "[REDACTED_SECRET_FIELD]"
    assert "[REDACTED_EMAIL]" in nested["note"]
    assert "[REDACTED_IP]" in nested["items"][0]

    # Verify optional Google Cloud DLP adapter delegates cleanly when enabled.
    class _FakeDlpClient:
        def __init__(self) -> None:
            self.called = False

        def deidentify_content(self, *, request):
            self.called = True
            text = request["item"]["value"].replace("custom-secret-name", "[PERSON_NAME]")
            return SimpleNamespace(item=SimpleNamespace(value=text))

    fake_dlp = _FakeDlpClient()
    dlp_redactor = PIIRedactor(
        project_id="acme-shop-sandbox-001",
        enable_cloud_dlp=True,
        dlp_client=fake_dlp,
    )
    dlp_result = dlp_redactor.redact_text("Ticket opened by custom-secret-name.")
    assert fake_dlp.called is True
    assert dlp_result.used_cloud_dlp is True
    assert "[PERSON_NAME]" in dlp_result.redacted_text


def test_structured_json_logging_includes_trace_context_and_redacts_pii(span_exporter) -> None:
    buffer = io.StringIO()
    logger = configure_structured_logging(level="INFO", stream=buffer)

    with traced_span("test.root_operation", {"service.name": "checkout-api"}):
        logger.info(
            "incident_received",
            customer="jordan.lee@example.com",
            client_ip="192.0.2.42",
            authorization="should-not-appear",
        )

    lines = [line for line in buffer.getvalue().splitlines() if line.strip()]
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["event"] == "incident_received"
    assert parsed["severity"] == "INFO"
    assert "timestamp" in parsed
    assert len(parsed["trace_id"]) == 32
    assert len(parsed["span_id"]) == 16
    assert parsed["customer"] == "[REDACTED_EMAIL]"
    assert parsed["client_ip"] == "[REDACTED_IP]"
    assert parsed["authorization"] == "[REDACTED_SECRET_FIELD]"


async def test_audit_plugin_captures_paired_intent_and_outcome_with_otel_spans(
    span_exporter,
) -> None:
    buffer = io.StringIO()
    configure_structured_logging(level="INFO", stream=buffer)
    audit = IntentOutcomeAuditPlugin()

    tool_call = types.Content(
        role="model",
        parts=[
            types.Part(
                function_call=types.FunctionCall(
                    id="fc-metrics-1",
                    name="fetch_service_health_metrics",
                    args={"service_name": "checkout-api", "window_minutes": 30},
                )
            )
        ],
    )
    fake = FakeLlm(responses=[tool_call, "checkout-api error rate is 12.4% (SLO breached)."])
    agent = Agent(
        name="audited_telemetry_agent",
        model=fake,
        instruction="Fetch metrics.",
        tools=[fetch_service_health_metrics],
    )
    app = App(name="test_audit_plugin", root_agent=agent, plugins=[audit])
    runner = InMemoryRunner(app=app)
    session = await runner.session_service.create_session(app_name=app.name, user_id="u1")

    with traced_span("test.e2e_request"):
        _ = [
            e
            async for e in runner.run_async(
                user_id="u1",
                session_id=session.id,
                new_message=types.Content(
                    role="user", parts=[types.Part(text="Check checkout-api health.")]
                ),
            )
        ]

    tool_intents = [r for r in audit.records if r.kind == "tool" and r.phase == "intent"]
    tool_outcomes = [r for r in audit.records if r.kind == "tool" and r.phase == "outcome"]
    assert len(tool_intents) == 1
    assert len(tool_outcomes) == 1
    assert tool_intents[0].action_id == tool_outcomes[0].action_id
    assert tool_intents[0].target == "fetch_service_health_metrics"
    assert tool_outcomes[0].status == "ok"
    assert tool_outcomes[0].duration_ms is not None

    model_intents = [r for r in audit.records if r.kind == "model" and r.phase == "intent"]
    model_outcomes = [r for r in audit.records if r.kind == "model" and r.phase == "outcome"]
    assert len(model_intents) == 2
    assert len(model_outcomes) == 2

    # Verify OpenTelemetry captured linked spans from request -> tool.
    spans = span_exporter.get_finished_spans()
    span_names = {s.name for s in spans}
    assert "test.e2e_request" in span_names
    assert "adk.invocation" in span_names
    assert "adk.tool.fetch_service_health_metrics" in span_names
    assert "tool.fetch_service_health_metrics" in span_names

    # Structured JSON log lines must all parse cleanly as valid JSON.
    raw_lines = [line for line in buffer.getvalue().splitlines() if line.strip()]
    assert raw_lines
    parsed_events = [json.loads(line)["event"] for line in raw_lines]
    assert "agent_tool_intent" in parsed_events
    assert "agent_tool_outcome" in parsed_events
