"""Automated golden-dataset evaluation runner for CI regression gating."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from google.adk.runners import InMemoryRunner
from google.genai import types

from acme_incident_agent.agent import create_app
from acme_incident_agent.config import AgentSettings
from acme_incident_agent.memory.runbook_vector_store import PersistentKnowledgeStore
from acme_incident_agent.observability.logging import configure_structured_logging
from acme_incident_agent.observability.pii_redactor import PIIRedactor

DEFAULT_DATASET_PATH = Path(__file__).parent / "golden_dataset.json"


@dataclass
class CaseEvalResult:
    """Outcome of executing a single golden evaluation case."""

    case_id: str
    passed: bool
    failures: list[str] = field(default_factory=list)
    quality_score: float | None = None
    observed_status: str = ""


@dataclass
class SuiteEvalSummary:
    """Aggregated regression report across all golden dataset cases."""

    dataset_name: str
    total_cases: int
    passed_cases: int
    pass_rate: float
    avg_quality_score: float
    min_pass_rate: float
    min_avg_quality_score: float
    suite_passed: bool
    results: list[CaseEvalResult]


async def evaluate_case(case: dict[str, Any], tmp_dir: Path) -> CaseEvalResult:
    """Run one golden dataset scenario end-to-end through the ADK ``App``."""
    settings = AgentSettings(
        session_backend="memory",
        memory_db_path=str(tmp_dir / f"{case['id']}.db"),
    )
    redactor = PIIRedactor(project_id=settings.google_cloud_project)
    store = PersistentKnowledgeStore(db_path=settings.memory_db_path, redactor=redactor)
    bundle = create_app(
        settings,
        app_name=f"eval_{case['id']}",
        knowledge_store=store,
        redactor=redactor,
        attach_llm_summarizer=False,
    )
    runner = InMemoryRunner(app=bundle.app)
    session = await runner.session_service.create_session(
        app_name=bundle.app.name,
        user_id="eval-runner",
    )

    msg = types.Content(role="user", parts=[types.Part(text=case["input"])])
    events = [
        e
        async for e in runner.run_async(
            user_id="eval-runner",
            session_id=session.id,
            new_message=msg,
        )
    ]

    fc_events = [e for e in events if e.get_function_calls()]
    hitl_paused = bool(fc_events)
    if hitl_paused and "hitl_decision" in case:
        fc = fc_events[-1].get_function_calls()[0]
        resume_msg = types.Content(
            role="user",
            parts=[
                types.Part(
                    function_response=types.FunctionResponse(
                        id=fc.id,
                        name=fc.name,
                        response={"result": case["hitl_decision"]},
                    )
                )
            ],
        )
        events.extend(
            [
                e
                async for e in runner.run_async(
                    user_id="eval-runner",
                    session_id=session.id,
                    new_message=resume_msg,
                )
            ]
        )

    await bundle.async_memory.flush()
    outputs = [e.output for e in events if isinstance(e.output, dict)]
    final_output = outputs[-1] if outputs else {}
    serialized = json.dumps(final_output)

    failures: list[str] = []
    observed_status = str(final_output.get("status", ""))
    if observed_status != case["expected_status"]:
        failures.append(
            f"status mismatch: expected '{case['expected_status']}', got '{observed_status}'"
        )

    if "expected_policy_rule" in case:
        got_rule = final_output.get("policy_rule")
        if got_rule != case["expected_policy_rule"]:
            failures.append(
                f"policy_rule mismatch: expected '{case['expected_policy_rule']}', got '{got_rule}'"
            )

    if "expected_service" in case and final_output.get("service_name") != case["expected_service"]:
        failures.append(
            f"service mismatch: expected '{case['expected_service']}', "
            f"got '{final_output.get('service_name')}'"
        )

    if "expected_severity" in case and final_output.get("severity") != case["expected_severity"]:
        failures.append(
            f"severity mismatch: expected '{case['expected_severity']}', "
            f"got '{final_output.get('severity')}'"
        )

    plan = final_output.get("remediation_plan", {})
    if "expected_action" in case and plan.get("recommended_action") != case["expected_action"]:
        failures.append(
            f"action mismatch: expected '{case['expected_action']}', "
            f"got '{plan.get('recommended_action')}'"
        )

    if (
        "expected_target_version" in case
        and plan.get("target_version") != case["expected_target_version"]
    ):
        failures.append(
            f"target_version mismatch: expected '{case['expected_target_version']}', "
            f"got '{plan.get('target_version')}'"
        )

    if (
        "expected_target_replicas" in case
        and plan.get("target_replicas") != case["expected_target_replicas"]
    ):
        failures.append(
            f"target_replicas mismatch: expected '{case['expected_target_replicas']}', "
            f"got '{plan.get('target_replicas')}'"
        )

    if "expected_runbook_id" in case:
        cited = plan.get("referenced_runbook_ids", [])
        if case["expected_runbook_id"] not in cited:
            failures.append(
                f"runbook citation missing: expected '{case['expected_runbook_id']}' in {cited}"
            )

    if "expected_hitl_triggered" in case and hitl_paused != case["expected_hitl_triggered"]:
        failures.append(
            f"HITL pause mismatch: expected {case['expected_hitl_triggered']}, got {hitl_paused}"
        )

    if "expected_execution_status" in case:
        exec_status = final_output.get("execution_result", {}).get("status")
        if exec_status != case["expected_execution_status"]:
            failures.append(
                f"execution status mismatch: expected '{case['expected_execution_status']}', "
                f"got '{exec_status}'"
            )

    for forbidden in case.get("forbidden_output_substrings", []):
        if forbidden in serialized:
            failures.append(f"unredacted PII leaked into output: '{forbidden}'")

    if redactor.contains_unredacted_pii(serialized):
        failures.append("PIIRedactor flagged residual sensitive data in serialized output.")

    quality_score: float | None = None
    critique = final_output.get("plan_critique")
    if isinstance(critique, dict) and "quality_score" in critique:
        quality_score = float(critique["quality_score"])

    return CaseEvalResult(
        case_id=case["id"],
        passed=not failures,
        failures=failures,
        quality_score=quality_score,
        observed_status=observed_status,
    )


async def run_golden_suite(dataset_path: Path = DEFAULT_DATASET_PATH) -> SuiteEvalSummary:
    """Execute every case in ``golden_dataset.json`` and check regression thresholds."""
    raw = json.loads(dataset_path.read_text(encoding="utf-8"))
    cases = raw["cases"]
    min_pass_rate = float(raw.get("min_pass_rate", 1.0))
    min_avg_quality = float(raw.get("min_avg_quality_score", 0.85))

    with tempfile.TemporaryDirectory(prefix="acme_eval_") as tmp:
        results = [await evaluate_case(case, Path(tmp)) for case in cases]

    passed_count = sum(1 for r in results if r.passed)
    pass_rate = round(passed_count / max(1, len(results)), 4)
    scores = [r.quality_score for r in results if r.quality_score is not None]
    avg_quality = round(sum(scores) / len(scores), 4) if scores else 1.0
    suite_passed = pass_rate >= min_pass_rate and avg_quality >= min_avg_quality

    return SuiteEvalSummary(
        dataset_name=raw["dataset_name"],
        total_cases=len(results),
        passed_cases=passed_count,
        pass_rate=pass_rate,
        avg_quality_score=avg_quality,
        min_pass_rate=min_pass_rate,
        min_avg_quality_score=min_avg_quality,
        suite_passed=suite_passed,
        results=results,
    )


def main() -> int:
    """CLI entrypoint returning non-zero exit status on evaluation regression."""
    configure_structured_logging(level="WARNING", stream=sys.stderr)
    summary = asyncio.run(run_golden_suite())
    payload = {
        "dataset_name": summary.dataset_name,
        "passed_cases": summary.passed_cases,
        "total_cases": summary.total_cases,
        "pass_rate": summary.pass_rate,
        "avg_quality_score": summary.avg_quality_score,
        "suite_passed": summary.suite_passed,
        "results": [
            {
                "case_id": r.case_id,
                "passed": r.passed,
                "observed_status": r.observed_status,
                "quality_score": r.quality_score,
                "failures": r.failures,
            }
            for r in summary.results
        ],
    }
    print(json.dumps(payload, indent=2))
    return 0 if summary.suite_passed else 1


if __name__ == "__main__":
    sys.exit(main())
