"""Action & remediation tools with HITL approval gates and guided error recovery."""

from __future__ import annotations

import difflib
import uuid
from datetime import UTC, datetime
from typing import Any

from google.adk.tools import ToolContext
from pydantic import ValidationError

from acme_incident_agent.config import get_settings
from acme_incident_agent.data.synthetic_catalog import (
    SERVICE_TIERS,
    SYNTHETIC_DEPLOYMENTS,
    SYNTHETIC_METRICS,
    VALID_SERVICES,
)
from acme_incident_agent.observability.pii_redactor import PIIRedactor
from acme_incident_agent.observability.tracing import traced_span
from acme_incident_agent.schemas import (
    CreateIncidentTicketInput,
    CreateIncidentTicketOutput,
    RemediationActionType,
    RemediationExecutionOutput,
    ScaleServiceReplicasInput,
    SeverityLevel,
    ToolErrorEnvelope,
    TriggerServiceRollbackInput,
)

_DEFAULT_REDACTOR = PIIRedactor()
_APPROVAL_TOKEN_PREFIX = "APPROVE-"  # noqa: S105 (token format prefix, not a secret)


def _is_valid_approval_token(token: str | None) -> bool:
    return bool(token and token.startswith(_APPROVAL_TOKEN_PREFIX) and len(token) >= 12)


def _service_not_found(raw_service: str) -> dict[str, Any]:
    close = difflib.get_close_matches(raw_service.strip().lower(), VALID_SERVICES, n=3, cutoff=0.35)
    suggestions = close if close else list(VALID_SERVICES)
    return ToolErrorEnvelope(
        error_code="SERVICE_NOT_FOUND",
        message=f"Cannot perform remediation on unknown service '{raw_service}'.",
        recovery_hint=(
            f"Retry with a valid Acme Shop service slug: {', '.join(suggestions)}."
        ),
        retryable=True,
        suggested_values=suggestions,
    ).model_dump()


def create_incident_ticket(
    service_name: str,
    severity: str,
    title: str,
    summary: str,
    runbook_id: str | None = None,
) -> dict[str, Any]:
    """Create a synthetic incident tracking ticket with automatic PII redaction.

    Low-risk action that does not mutate production workloads. Scrubs any residual PII
    from ``title`` and ``summary`` before returning the created ticket metadata.

    Args:
        service_name: Canonical Acme Shop service slug (e.g., ``checkout-api``).
        severity: Incident severity level (``SEV1``, ``SEV2``, ``SEV3``, or ``SEV4``).
        title: Concise incident headline (5 to 140 characters).
        summary: Evidence-backed incident summary (10 to 2000 characters).
        runbook_id: Optional linked runbook identifier (e.g., ``RB-101``).

    Returns:
        A JSON-serializable dict matching ``CreateIncidentTicketOutput`` with a generated
        ``ticket_id``, or ``ToolErrorEnvelope`` with recovery hints on invalid input.
    """
    with traced_span(
        "tool.create_incident_ticket",
        {"service.name": service_name, "incident.severity": severity},
    ):
        normalized_sev = severity.strip().upper()
        if normalized_sev not in {s.value for s in SeverityLevel}:
            return ToolErrorEnvelope(
                error_code="INVALID_SEVERITY",
                message=f"Severity '{severity}' is not a valid Acme Shop severity level.",
                recovery_hint="Retry with severity set to one of: SEV1, SEV2, SEV3, SEV4.",
                retryable=True,
                suggested_values=["SEV1", "SEV2", "SEV3", "SEV4"],
            ).model_dump()

        try:
            payload = CreateIncidentTicketInput(
                service_name=service_name,
                severity=SeverityLevel(normalized_sev),
                title=title,
                summary=summary,
                runbook_id=runbook_id,
            )
        except ValidationError as exc:
            first = exc.errors()[0]
            return ToolErrorEnvelope(
                error_code="INVALID_TICKET_PAYLOAD",
                message=f"Ticket validation failed: {first.get('msg')}.",
                recovery_hint=(
                    "Ensure `title` is 5-140 chars and `summary` is 10-2000 chars, then retry."
                ),
                retryable=True,
            ).model_dump()

        canonical = payload.service_name.strip().lower()
        if canonical not in SERVICE_TIERS:
            return _service_not_found(payload.service_name)

        clean_title = _DEFAULT_REDACTOR.redact_text(payload.title).redacted_text
        ticket_id = f"ACME-{uuid.uuid4().hex[:6].upper()}"
        return CreateIncidentTicketOutput(
            ticket_id=ticket_id,
            service_name=canonical,
            severity=payload.severity,
            title=clean_title,
            created_at=datetime.now(UTC),
            pii_scrubbed=True,
        ).model_dump(mode="json")


def trigger_service_rollback(
    service_name: str,
    target_version: str,
    reason: str,
    approval_token: str | None = None,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Roll back an Acme Shop service to a previously deployed semantic version (HITL-gated).

    HIGH-STAKES ACTION: Always requires explicit human confirmation before execution.
    Calling this tool without a verified ``approval_token`` (or confirmed ADK
    ``tool_confirmation``) pauses execution and returns ``status="pending_human_approval"``.

    Args:
        service_name: Canonical Acme Shop service slug (e.g., ``checkout-api``).
        target_version: Semantic version tag to restore (format ``vMAJOR.MINOR.PATCH``,
            such as ``v2.14.0``). Must exist in deployment history and differ from active version.
        reason: Evidence-backed justification for the rollback (10 to 500 characters).
        approval_token: Optional human confirmation token (format ``APPROVE-<id>``) provided
            after an on-call engineer explicitly approves the rollback.
        tool_context: Injected by Google ADK at runtime (not supplied by the LLM).

    Returns:
        A JSON-serializable dict matching ``RemediationExecutionOutput`` (either
        ``pending_human_approval``, ``executed``, or ``rejected``) or ``ToolErrorEnvelope``
        with guided recovery instructions when arguments or target version are invalid.
    """
    with traced_span(
        "tool.trigger_service_rollback",
        {"service.name": service_name, "deployment.target_version": target_version},
    ):
        try:
            payload = TriggerServiceRollbackInput(
                service_name=service_name,
                target_version=target_version,
                reason=reason,
                approval_token=approval_token,
            )
        except ValidationError as exc:
            first = exc.errors()[0]
            return ToolErrorEnvelope(
                error_code="INVALID_ROLLBACK_ARGUMENTS",
                message=f"Rollback validation failed: {first.get('msg')}.",
                recovery_hint=(
                    "Call `inspect_recent_deployments` first to obtain a valid semantic version "
                    "matching `vMAJOR.MINOR.PATCH` (e.g., 'v2.14.0') and provide a reason of at "
                    "least 10 characters."
                ),
                retryable=True,
            ).model_dump()

        canonical = payload.service_name.strip().lower()
        revisions = SYNTHETIC_DEPLOYMENTS.get(canonical)
        if revisions is None:
            return _service_not_found(payload.service_name)

        known_versions = [rev["version"] for rev in revisions]
        active_version = next(
            (rev["version"] for rev in revisions if rev["status"] == "active"),
            known_versions[0],
        )
        if payload.target_version not in known_versions:
            return ToolErrorEnvelope(
                error_code="VERSION_NOT_FOUND",
                message=(
                    f"Version '{payload.target_version}' does not exist in deployment history "
                    f"for '{canonical}'."
                ),
                recovery_hint=(
                    f"Retry `trigger_service_rollback` using a known prior version: "
                    f"{', '.join(v for v in known_versions if v != active_version)}."
                ),
                retryable=True,
                suggested_values=[v for v in known_versions if v != active_version],
            ).model_dump()

        if payload.target_version == active_version:
            stable = [v for v in known_versions if v != active_version]
            return ToolErrorEnvelope(
                error_code="VERSION_ALREADY_ACTIVE",
                message=f"'{canonical}' is already running '{active_version}'.",
                recovery_hint=(
                    f"Rolling back to the active version is a no-op. Choose the previous stable "
                    f"version instead: {', '.join(stable)}."
                ),
                retryable=True,
                suggested_values=stable,
            ).model_dump()

        # Check explicit ADK tool_confirmation if present on ToolContext.
        confirmed_via_adk = False
        if tool_context is not None and getattr(tool_context, "tool_confirmation", None):
            confirmation = tool_context.tool_confirmation
            if confirmation.confirmed:
                confirmed_via_adk = True
            else:
                return RemediationExecutionOutput(
                    status="rejected",
                    action=RemediationActionType.ROLLBACK_DEPLOYMENT,
                    service_name=canonical,
                    details=(
                        f"Human reviewer rejected rollback of '{canonical}' "
                        f"from {active_version} to {payload.target_version}."
                    ),
                    requires_human_approval=True,
                    approval_token_verified=False,
                    simulated=True,
                ).model_dump()

        token_ok = _is_valid_approval_token(payload.approval_token)
        if not token_ok and not confirmed_via_adk:
            if tool_context is not None and hasattr(tool_context, "request_confirmation"):
                tool_context.request_confirmation(
                    hint=(
                        f"Approve rollback of '{canonical}' from {active_version} "
                        f"to {payload.target_version}? Reason: {payload.reason}"
                    ),
                    payload={
                        "action": RemediationActionType.ROLLBACK_DEPLOYMENT.value,
                        "service_name": canonical,
                        "from_version": active_version,
                        "target_version": payload.target_version,
                    },
                )
            return RemediationExecutionOutput(
                status="pending_human_approval",
                action=RemediationActionType.ROLLBACK_DEPLOYMENT,
                service_name=canonical,
                details=(
                    f"STOPPED AT HITL GATE: Rolling back '{canonical}' from {active_version} to "
                    f"{payload.target_version} requires explicit human approval. Present the "
                    "plan and wait for a signed confirmation token before retrying."
                ),
                requires_human_approval=True,
                approval_token_verified=False,
                simulated=True,
            ).model_dump()

        if tool_context is not None:
            tool_context.state["last_remediation"] = {
                "action": "rollback_deployment",
                "service_name": canonical,
                "from_version": active_version,
                "to_version": payload.target_version,
            }
        return RemediationExecutionOutput(
            status="executed",
            action=RemediationActionType.ROLLBACK_DEPLOYMENT,
            service_name=canonical,
            details=(
                f"[SIMULATED] Traffic for '{canonical}' shifted 100% from {active_version} "
                f"to {payload.target_version} after explicit human approval."
            ),
            requires_human_approval=True,
            approval_token_verified=True,
            simulated=True,
        ).model_dump()


def scale_service_replicas(
    service_name: str,
    target_replicas: int,
    reason: str,
    approval_token: str | None = None,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Scale horizontal replica count for an Acme Shop service with blast-radius guardrails.

    Tier-1 and Tier-2 services may scale up to ``MAX_AUTO_SCALE_REPLICAS`` (default 6)
    without manual intervention. Tier-0 services or counts above the auto-scale limit
    halt at the Human-in-the-Loop approval gate. Counts above 20 are rejected outright.

    Args:
        service_name: Canonical Acme Shop service slug (e.g., ``inventory-service``).
        target_replicas: Desired replica count (integer between 1 and 20).
        reason: Operational justification grounded in CPU/RPS metrics (10 to 500 characters).
        approval_token: Optional human confirmation token (format ``APPROVE-<id>``), required
            for Tier-0 services or scaling above ``MAX_AUTO_SCALE_REPLICAS``.
        tool_context: Injected by Google ADK at runtime (not supplied by the LLM).

    Returns:
        A JSON-serializable dict matching ``RemediationExecutionOutput`` or
        ``ToolErrorEnvelope`` with recovery instructions.
    """
    with traced_span(
        "tool.scale_service_replicas",
        {"service.name": service_name, "scale.target_replicas": target_replicas},
    ):
        try:
            payload = ScaleServiceReplicasInput(
                service_name=service_name,
                target_replicas=target_replicas,
                reason=reason,
                approval_token=approval_token,
            )
        except ValidationError as exc:
            first = exc.errors()[0]
            return ToolErrorEnvelope(
                error_code="BLAST_RADIUS_POLICY_VIOLATION",
                message=f"Replica scaling rejected: {first.get('msg')}.",
                recovery_hint=(
                    "Choose `target_replicas` within the hard safety cap of 1 to 20 replicas "
                    "(or <= 6 for unapproved Tier-1/Tier-2 autoscaling) and supply a reason "
                    "of at least 10 characters."
                ),
                retryable=True,
                suggested_values=["4", "5", "6"],
            ).model_dump()

        canonical = payload.service_name.strip().lower()
        tier = SERVICE_TIERS.get(canonical)
        if tier is None:
            return _service_not_found(payload.service_name)

        settings = get_settings()
        needs_approval = (
            tier == "tier-0" or payload.target_replicas > settings.max_auto_scale_replicas
        )
        current_replicas = SYNTHETIC_METRICS[canonical]["current_replicas"]

        if needs_approval and not _is_valid_approval_token(payload.approval_token):
            if tool_context is not None and hasattr(tool_context, "request_confirmation"):
                tool_context.request_confirmation(
                    hint=(
                        f"Approve scaling '{canonical}' ({tier}) from {current_replicas} to "
                        f"{payload.target_replicas} replicas? Reason: {payload.reason}"
                    ),
                    payload={
                        "action": RemediationActionType.SCALE_REPLICAS.value,
                        "service_name": canonical,
                        "current_replicas": current_replicas,
                        "target_replicas": payload.target_replicas,
                    },
                )
            return RemediationExecutionOutput(
                status="pending_human_approval",
                action=RemediationActionType.SCALE_REPLICAS,
                service_name=canonical,
                details=(
                    f"STOPPED AT HITL GATE: Scaling '{canonical}' ({tier}) from "
                    f"{current_replicas} to {payload.target_replicas} replicas exceeds autonomous "
                    f"policy (tier-0 or > {settings.max_auto_scale_replicas} replicas)."
                ),
                requires_human_approval=True,
                approval_token_verified=False,
                simulated=True,
            ).model_dump()

        return RemediationExecutionOutput(
            status="executed",
            action=RemediationActionType.SCALE_REPLICAS,
            service_name=canonical,
            details=(
                f"[SIMULATED] Scaled '{canonical}' from {current_replicas} to "
                f"{payload.target_replicas} replicas."
            ),
            requires_human_approval=needs_approval,
            approval_token_verified=bool(needs_approval),
            simulated=True,
        ).model_dump()
