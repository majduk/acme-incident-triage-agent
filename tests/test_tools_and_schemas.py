"""Tests for Rubric Category 1: Tool & Interface Design."""

from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest
from google.adk.tools import FunctionTool
from pydantic import ValidationError

from acme_incident_agent.schemas import (
    FetchServiceHealthMetricsInput,
    ScaleServiceReplicasInput,
    TriggerServiceRollbackInput,
    export_tool_json_schemas,
)
from acme_incident_agent.tools import (
    create_incident_ticket,
    fetch_service_health_metrics,
    inspect_recent_deployments,
    lookup_past_incidents,
    query_recent_error_logs,
    scale_service_replicas,
    search_incident_runbooks,
    trigger_service_rollback,
)

ALL_TOOLS = [
    fetch_service_health_metrics,
    query_recent_error_logs,
    inspect_recent_deployments,
    search_incident_runbooks,
    lookup_past_incidents,
    create_incident_ticket,
    trigger_service_rollback,
    scale_service_replicas,
]


def test_every_tool_has_comprehensive_docstring_and_arg_docs() -> None:
    for fn in ALL_TOOLS:
        doc = inspect.getdoc(fn) or ""
        assert len(doc) >= 120, f"{fn.__name__} docstring is too brief"
        assert "Args:" in doc, f"{fn.__name__} missing Args section"
        assert "Returns:" in doc, f"{fn.__name__} missing Returns section"
        for param_name in inspect.signature(fn).parameters:
            assert f"{param_name}:" in doc, f"{fn.__name__} missing doc for '{param_name}'"


def test_tool_names_are_descriptive_and_adk_wrappable() -> None:
    generic_names = {"update", "run", "query", "execute", "handle", "do_action"}
    for fn in ALL_TOOLS:
        assert fn.__name__ not in generic_names
        assert len(fn.__name__.split("_")) >= 3, f"Expected verb_adj_noun name, got {fn.__name__}"
        wrapped = FunctionTool(func=fn)
        assert wrapped.name == fn.__name__


def test_explicit_json_schemas_enforce_strict_inputs() -> None:
    schemas = export_tool_json_schemas()
    assert "FetchServiceHealthMetricsInput" in schemas
    assert "RemediationPlan" in schemas
    assert schemas["FetchServiceHealthMetricsInput"]["additionalProperties"] is False

    with pytest.raises(ValidationError):
        FetchServiceHealthMetricsInput(
            service_name="checkout-api",
            window_minutes=30,
            hallucinated_param="boom",  # type: ignore[call-arg]
        )

    with pytest.raises(ValidationError):
        TriggerServiceRollbackInput(
            service_name="checkout-api",
            target_version="latest",  # violates semver pattern ^v\d+\.\d+\.\d+$
            reason="Rollback bad release immediately.",
        )

    with pytest.raises(ValidationError):
        ScaleServiceReplicasInput(
            service_name="inventory-service",
            target_replicas=50,  # violates hard cap <= 20
            reason="Scale aggressively for traffic.",
        )


def test_guided_error_handling_suggests_recovery_instead_of_crashing(
    temp_knowledge_store,
) -> None:
    unknown = fetch_service_health_metrics("checkout_ap")
    assert unknown["status"] == "error"
    assert unknown["error_code"] == "SERVICE_NOT_FOUND"
    assert "checkout-api" in unknown["suggested_values"]
    assert "Retry" in unknown["recovery_hint"]

    bad_window = fetch_service_health_metrics("checkout-api", window_minutes=1)
    assert bad_window["status"] == "error"
    assert bad_window["error_code"] == "INVALID_TOOL_ARGUMENTS"
    assert "window_minutes" in bad_window["recovery_hint"]

    bad_sev = query_recent_error_logs("checkout-api", min_severity="FATAL")
    assert bad_sev["status"] == "error"
    assert bad_sev["error_code"] == "INVALID_SEVERITY_FILTER"
    assert set(bad_sev["suggested_values"]) == {"WARNING", "ERROR", "CRITICAL"}

    bad_query = search_incident_runbooks("hi")
    assert bad_query["status"] == "error"
    assert bad_query["error_code"] == "INVALID_SEARCH_QUERY"

    bad_ver = trigger_service_rollback(
        service_name="checkout-api",
        target_version="v9.9.9",
        reason="Investigating 503 error spike on checkout-api.",
    )
    assert bad_ver["status"] == "error"
    assert bad_ver["error_code"] == "VERSION_NOT_FOUND"
    assert "v2.14.0" in bad_ver["suggested_values"]

    same_ver = trigger_service_rollback(
        service_name="checkout-api",
        target_version="v2.15.0",
        reason="Investigating 503 error spike on checkout-api.",
    )
    assert same_ver["status"] == "error"
    assert same_ver["error_code"] == "VERSION_ALREADY_ACTIVE"
    assert "v2.14.0" in same_ver["suggested_values"]

    blast_radius = scale_service_replicas(
        service_name="inventory-service",
        target_replicas=99,
        reason="Attempt unbounded horizontal scaling.",
    )
    assert blast_radius["status"] == "error"
    assert blast_radius["error_code"] == "BLAST_RADIUS_POLICY_VIOLATION"


def test_error_logs_and_ticket_creation_redact_pii() -> None:
    logs = query_recent_error_logs("checkout-api", min_severity="ERROR")
    assert logs["status"] == "ok"
    assert logs["pii_redacted_count"] >= 3
    joined = " ".join(entry["message"] for entry in logs["entries"])
    assert "jordan.lee@example.com" not in joined
    assert "192.0.2.42" not in joined
    assert "555-0142" not in joined
    assert "[REDACTED_EMAIL]" in joined

    ticket = create_incident_ticket(
        service_name="checkout-api",
        severity="SEV1",
        title="Outage impacting jordan.lee@example.com from 192.0.2.42",
        summary="DB_POOL_TIMEOUT errors spiked after v2.15.0 deployment.",
        runbook_id="RB-101",
    )
    assert ticket["status"] == "ok"
    assert ticket["ticket_id"].startswith("ACME-")
    assert "jordan.lee@example.com" not in ticket["title"]


def test_rollback_hitl_gate_requires_approval_or_confirmation() -> None:
    paused = trigger_service_rollback(
        service_name="checkout-api",
        target_version="v2.14.0",
        reason="Revert v2.15.0 DB pool size regression.",
    )
    assert paused["status"] == "pending_human_approval"
    assert paused["requires_human_approval"] is True
    assert paused["approval_token_verified"] is False

    executed = trigger_service_rollback(
        service_name="checkout-api",
        target_version="v2.14.0",
        reason="Revert v2.15.0 DB pool size regression.",
        approval_token="APPROVE-UNIT1234",
    )
    assert executed["status"] == "executed"
    assert executed["approval_token_verified"] is True

    rejected_ctx = SimpleNamespace(tool_confirmation=SimpleNamespace(confirmed=False), state={})
    rejected = trigger_service_rollback(
        service_name="checkout-api",
        target_version="v2.14.0",
        reason="Revert v2.15.0 DB pool size regression.",
        tool_context=rejected_ctx,  # type: ignore[arg-type]
    )
    assert rejected["status"] == "rejected"
