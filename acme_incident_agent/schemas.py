"""Explicit Pydantic v2 JSON schemas for tool inputs, tool outputs, and agent handoffs.

Input schemas use ``extra="forbid"`` to strictly validate LLM-generated arguments and
prevent silently ignoring hallucinated parameters. All error responses follow
``ToolErrorEnvelope`` so the model receives actionable recovery instructions.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class SeverityLevel(StrEnum):
    """Incident severity levels matching the Acme Shop SRE rubric."""

    SEV1 = "SEV1"
    SEV2 = "SEV2"
    SEV3 = "SEV3"
    SEV4 = "SEV4"


class RemediationActionType(StrEnum):
    """Supported remediation actions ordered by operational blast radius."""

    OBSERVE_ONLY = "observe_only"
    CREATE_TICKET = "create_ticket"
    SCALE_REPLICAS = "scale_replicas"
    ROLLBACK_DEPLOYMENT = "rollback_deployment"


class ToolErrorEnvelope(BaseModel):
    """Structured error returned to the LLM with explicit recovery guidance."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["error"] = "error"
    error_code: str = Field(description="Machine-readable error category.")
    message: str = Field(description="Human-readable summary of what failed.")
    recovery_hint: str = Field(
        description="Concrete step-by-step instruction telling the agent how to recover."
    )
    retryable: bool = Field(
        default=True,
        description="Whether retrying with corrected parameters is expected to succeed.",
    )
    suggested_values: list[str] = Field(
        default_factory=list,
        description="Valid candidate parameter values to help the agent self-correct.",
    )


# ---------------------------------------------------------------------------
# Tool Input & Output Schemas
# ---------------------------------------------------------------------------


class FetchServiceHealthMetricsInput(BaseModel):
    """Strict input schema for ``fetch_service_health_metrics``."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(
        min_length=2,
        max_length=64,
        description="Canonical Acme Shop service slug (e.g., 'checkout-api').",
    )
    window_minutes: int = Field(
        default=30,
        ge=5,
        le=1440,
        description="Lookback window in minutes (between 5 and 1440).",
    )


class ServiceHealthMetricsOutput(BaseModel):
    """Structured output schema for ``fetch_service_health_metrics``."""

    status: Literal["ok"] = "ok"
    service_name: str
    tier: str
    window_minutes: int
    requests_per_second: float = Field(ge=0.0)
    error_rate_pct: float = Field(ge=0.0, le=100.0)
    p50_latency_ms: int = Field(ge=0)
    p99_latency_ms: int = Field(ge=0)
    cpu_utilization_pct: float = Field(ge=0.0, le=100.0)
    memory_utilization_pct: float = Field(ge=0.0, le=100.0)
    current_replicas: int = Field(ge=0)
    active_version: str
    slo_breached: bool
    summary: str


class QueryRecentErrorLogsInput(BaseModel):
    """Strict input schema for ``query_recent_error_logs``."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(
        min_length=2,
        max_length=64,
        description="Canonical Acme Shop service slug.",
    )
    min_severity: Literal["WARNING", "ERROR", "CRITICAL"] = Field(
        default="ERROR",
        description="Minimum log severity to return.",
    )
    limit: int = Field(
        default=10,
        ge=1,
        le=50,
        description="Maximum number of redacted log records to return (1-50).",
    )


class RedactedLogEntry(BaseModel):
    """Single PII-redacted synthetic log entry."""

    timestamp: str
    severity: Literal["WARNING", "ERROR", "CRITICAL"]
    trace_id: str
    error_code: str
    message: str


class QueryRecentErrorLogsOutput(BaseModel):
    """Structured output schema for ``query_recent_error_logs``."""

    status: Literal["ok"] = "ok"
    service_name: str
    min_severity: str
    total_matched: int = Field(ge=0)
    pii_redacted_count: int = Field(ge=0)
    entries: list[RedactedLogEntry]


class InspectRecentDeploymentsInput(BaseModel):
    """Strict input schema for ``inspect_recent_deployments``."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(
        min_length=2,
        max_length=64,
        description="Canonical Acme Shop service slug.",
    )
    limit: int = Field(
        default=5,
        ge=1,
        le=20,
        description="Maximum number of deployment revisions to inspect (1-20).",
    )


class DeploymentRevision(BaseModel):
    """Metadata describing a synthetic deployment revision."""

    revision_id: str
    version: str
    deployed_at: str
    status: Literal["active", "previous_stable", "rolled_back"]
    change_summary: str
    commit_sha: str
    author_team: str


class InspectRecentDeploymentsOutput(BaseModel):
    """Structured output schema for ``inspect_recent_deployments``."""

    status: Literal["ok"] = "ok"
    service_name: str
    active_version: str
    last_known_good_version: str
    deployments: list[DeploymentRevision]


class SearchIncidentRunbooksInput(BaseModel):
    """Strict input schema for ``search_incident_runbooks``."""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(
        min_length=3,
        max_length=300,
        description="Natural-language symptom, error code, or service description.",
    )
    service_name: str | None = Field(
        default=None,
        description="Optional canonical service slug to bias search ranking.",
    )
    top_k: int = Field(
        default=3,
        ge=1,
        le=10,
        description="Maximum number of runbook matches to return (1-10).",
    )


class RunbookMatch(BaseModel):
    """Single runbook hit returned from the persistent vector store."""

    runbook_id: str
    title: str
    service_name: str
    similarity_score: float = Field(ge=0.0, le=1.0)
    steps: list[str]
    rollback_command_template: str


class SearchIncidentRunbooksOutput(BaseModel):
    """Structured output schema for ``search_incident_runbooks``."""

    status: Literal["ok"] = "ok"
    query: str
    backend: Literal["sqlite_vector", "vertex_ai_search"]
    matches: list[RunbookMatch]


class LookupPastIncidentsInput(BaseModel):
    """Strict input schema for ``lookup_past_incidents``."""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(
        min_length=3,
        max_length=300,
        description="Keywords, error code, or symptom to match against past postmortems.",
    )
    service_name: str | None = Field(
        default=None,
        description="Optional service filter.",
    )
    top_k: int = Field(default=3, ge=1, le=10)


class PastIncidentRecord(BaseModel):
    """Historical incident record retrieved from persistent memory."""

    incident_id: str
    service_name: str
    severity: SeverityLevel
    summary: str
    root_cause: str
    resolution: str
    similarity_score: float = Field(ge=0.0, le=1.0)


class LookupPastIncidentsOutput(BaseModel):
    """Structured output schema for ``lookup_past_incidents``."""

    status: Literal["ok"] = "ok"
    query: str
    matches: list[PastIncidentRecord]


class CreateIncidentTicketInput(BaseModel):
    """Strict input schema for ``create_incident_ticket``."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(min_length=2, max_length=64)
    severity: SeverityLevel
    title: str = Field(min_length=5, max_length=140)
    summary: str = Field(min_length=10, max_length=2000)
    runbook_id: str | None = Field(default=None, max_length=40)


class CreateIncidentTicketOutput(BaseModel):
    """Structured output schema for ``create_incident_ticket``."""

    status: Literal["ok"] = "ok"
    ticket_id: str
    service_name: str
    severity: SeverityLevel
    title: str
    created_at: datetime
    pii_scrubbed: bool = True


class TriggerServiceRollbackInput(BaseModel):
    """Strict input schema for high-stakes ``trigger_service_rollback``."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(min_length=2, max_length=64)
    target_version: str = Field(
        pattern=r"^v\d+\.\d+\.\d+$",
        description="Semantic version tag to roll back to (e.g., 'v2.14.0').",
    )
    reason: str = Field(min_length=10, max_length=500)
    approval_token: str | None = Field(
        default=None,
        description="Explicit human approval token issued by the HITL confirmation gate.",
    )


class ScaleServiceReplicasInput(BaseModel):
    """Strict input schema for ``scale_service_replicas``."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(min_length=2, max_length=64)
    target_replicas: int = Field(
        ge=1,
        le=20,
        description="Desired replica count (hard safety cap: 1 to 20).",
    )
    reason: str = Field(min_length=10, max_length=500)
    approval_token: str | None = Field(
        default=None,
        description="Required when scaling Tier-0 services or above auto-scale policy limit.",
    )


class RemediationExecutionOutput(BaseModel):
    """Structured output schema for remediation execution or pending HITL approval."""

    status: Literal["executed", "pending_human_approval", "rejected"]
    action: RemediationActionType
    service_name: str
    details: str
    requires_human_approval: bool
    approval_token_verified: bool = False
    simulated: bool = True


# ---------------------------------------------------------------------------
# Multi-Agent Handoff & HITL Schemas
# ---------------------------------------------------------------------------


class TriageAssessment(BaseModel):
    """Output schema for the intake triage router agent."""

    service_name: str = Field(
        description="Resolved canonical service slug, or 'unknown' if ambiguous."
    )
    severity: SeverityLevel
    symptom_summary: str
    requires_deep_rca: bool
    recommended_model_tier: Literal["fast", "reasoning"]
    needs_clarification: bool = False
    clarification_prompt: str | None = None


class RemediationPlan(BaseModel):
    """Structured output schema for the RCA & remediation planner agent."""

    service_name: str
    severity: SeverityLevel
    probable_root_cause: str
    confidence: float = Field(ge=0.0, le=1.0)
    supporting_evidence: list[str] = Field(min_length=1)
    referenced_runbook_ids: list[str] = Field(default_factory=list)
    referenced_incident_ids: list[str] = Field(default_factory=list)
    recommended_action: RemediationActionType
    target_version: str | None = None
    target_replicas: int | None = None
    verification_steps: list[str] = Field(min_length=1)
    requires_human_approval: bool
    rationale: str


class PlanCritique(BaseModel):
    """Structured self-evaluation critique produced by the policy critic agent."""

    approved: bool
    quality_score: float = Field(ge=0.0, le=1.0)
    evidence_score: float = Field(ge=0.0, le=1.0)
    runbook_score: float = Field(ge=0.0, le=1.0)
    policy_score: float = Field(ge=0.0, le=1.0)
    safety_score: float = Field(ge=0.0, le=1.0)
    blocking_issues: list[str] = Field(default_factory=list)
    revision_instructions: str = ""


class HumanApprovalDecision(BaseModel):
    """Explicit response schema required by the HITL ``RequestInput`` gate."""

    model_config = ConfigDict(extra="forbid")

    approved: bool = Field(description="True to authorize the high-stakes action, False to abort.")
    approver_role: str = Field(
        default="oncall_sre",
        description="Synthetic role of the human reviewer (e.g., 'oncall_sre').",
    )
    comment: str = Field(default="", max_length=300)
    approval_token: str | None = Field(
        default=None,
        description="Optional signed confirmation token recorded in the audit trail.",
    )


def export_tool_json_schemas() -> dict[str, dict[str, Any]]:
    """Export JSON Schema definitions for all strict tool inputs and outputs."""
    models: list[type[BaseModel]] = [
        FetchServiceHealthMetricsInput,
        ServiceHealthMetricsOutput,
        QueryRecentErrorLogsInput,
        QueryRecentErrorLogsOutput,
        InspectRecentDeploymentsInput,
        InspectRecentDeploymentsOutput,
        SearchIncidentRunbooksInput,
        SearchIncidentRunbooksOutput,
        LookupPastIncidentsInput,
        LookupPastIncidentsOutput,
        CreateIncidentTicketInput,
        CreateIncidentTicketOutput,
        TriggerServiceRollbackInput,
        ScaleServiceReplicasInput,
        RemediationExecutionOutput,
        ToolErrorEnvelope,
        TriageAssessment,
        RemediationPlan,
        PlanCritique,
        HumanApprovalDecision,
    ]
    return {model.__name__: model.model_json_schema() for model in models}
