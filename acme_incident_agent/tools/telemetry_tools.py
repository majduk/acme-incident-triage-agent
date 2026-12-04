"""Read-only telemetry tools with strict Pydantic validation and guided error recovery."""

from __future__ import annotations

import difflib
from typing import Any

from pydantic import ValidationError

from acme_incident_agent.data.synthetic_catalog import (
    SYNTHETIC_DEPLOYMENTS,
    SYNTHETIC_LOGS,
    SYNTHETIC_METRICS,
    VALID_SERVICES,
)
from acme_incident_agent.observability.pii_redactor import PIIRedactor
from acme_incident_agent.observability.tracing import traced_span
from acme_incident_agent.schemas import (
    DeploymentRevision,
    FetchServiceHealthMetricsInput,
    InspectRecentDeploymentsInput,
    InspectRecentDeploymentsOutput,
    QueryRecentErrorLogsInput,
    QueryRecentErrorLogsOutput,
    RedactedLogEntry,
    ServiceHealthMetricsOutput,
    ToolErrorEnvelope,
)

_SEVERITY_ORDER = {"WARNING": 1, "ERROR": 2, "CRITICAL": 3}
_DEFAULT_REDACTOR = PIIRedactor()


def _unknown_service_error(raw_service: str) -> dict[str, Any]:
    """Build a guided error response suggesting the closest valid service slugs."""
    normalized = raw_service.strip().lower()
    close = difflib.get_close_matches(normalized, VALID_SERVICES, n=3, cutoff=0.35)
    suggestions = close if close else list(VALID_SERVICES)
    return ToolErrorEnvelope(
        error_code="SERVICE_NOT_FOUND",
        message=f"Unknown Acme Shop service '{raw_service}'.",
        recovery_hint=(
            f"Retry the tool call using one of the canonical service slugs: "
            f"{', '.join(suggestions)}. If the user did not specify a valid service, "
            f"ask them to clarify from: {', '.join(VALID_SERVICES)}."
        ),
        retryable=True,
        suggested_values=suggestions,
    ).model_dump()


def _validation_error(tool_name: str, exc: ValidationError) -> dict[str, Any]:
    """Convert a Pydantic ``ValidationError`` into an actionable LLM recovery envelope."""
    first = exc.errors()[0]
    field_path = ".".join(str(part) for part in first.get("loc", ())) or "input"
    return ToolErrorEnvelope(
        error_code="INVALID_TOOL_ARGUMENTS",
        message=f"Invalid argument for '{tool_name}' at '{field_path}': {first.get('msg')}.",
        recovery_hint=(
            f"Fix the '{field_path}' parameter to satisfy the strict schema for '{tool_name}' "
            "and retry. Do not pass extra undocumented fields."
        ),
        retryable=True,
        suggested_values=list(VALID_SERVICES) if field_path == "service_name" else [],
    ).model_dump()


def fetch_service_health_metrics(
    service_name: str,
    window_minutes: int = 30,
) -> dict[str, Any]:
    """Fetch SLO health metrics (RPS, error rate, latency, CPU, memory) for an Acme Shop service.

    Use this read-only tool as the first telemetry check during incident triage to determine
    whether the service is breaching its error-rate or latency SLO and what version is active.

    Args:
        service_name: Canonical Acme Shop service slug (one of: ``checkout-api``,
            ``payment-gateway``, ``inventory-service``, ``catalog-search``,
            ``notification-worker``).
        window_minutes: Lookback aggregation window in minutes. Must be between 5 and 1440
            (24 hours). Defaults to 30.

    Returns:
        A JSON-serializable dict matching ``ServiceHealthMetricsOutput`` when ``status == "ok"``,
        or ``ToolErrorEnvelope`` with ``error_code``, ``recovery_hint``, and ``suggested_values``
        when validation fails or the service slug is unknown.
    """
    with traced_span(
        "tool.fetch_service_health_metrics",
        {"service.name": service_name, "telemetry.window_minutes": window_minutes},
    ):
        try:
            payload = FetchServiceHealthMetricsInput(
                service_name=service_name,
                window_minutes=window_minutes,
            )
        except ValidationError as exc:
            return _validation_error("fetch_service_health_metrics", exc)

        canonical = payload.service_name.strip().lower()
        metrics = SYNTHETIC_METRICS.get(canonical)
        if metrics is None:
            return _unknown_service_error(payload.service_name)

        output = ServiceHealthMetricsOutput(
            service_name=canonical,
            window_minutes=payload.window_minutes,
            **metrics,
        )
        return output.model_dump()


def query_recent_error_logs(
    service_name: str,
    min_severity: str = "ERROR",
    limit: int = 10,
) -> dict[str, Any]:
    """Query recent PII-redacted application error logs for a specific Acme Shop service.

    Automatically scrubs customer emails, phone numbers, IPv4 addresses, card numbers, SSNs,
    and credentials via ``PIIRedactor`` before returning log messages to the LLM context.

    Args:
        service_name: Canonical Acme Shop service slug (e.g., ``checkout-api``).
        min_severity: Minimum severity threshold to include. Must be one of ``WARNING``,
            ``ERROR``, or ``CRITICAL`` (case-insensitive). Defaults to ``ERROR``.
        limit: Maximum number of log entries to return, between 1 and 50. Defaults to 10.

    Returns:
        A JSON-serializable dict matching ``QueryRecentErrorLogsOutput`` including
        ``pii_redacted_count`` and sanitized log entries, or ``ToolErrorEnvelope`` with
        recovery instructions if parameters are invalid.
    """
    with traced_span(
        "tool.query_recent_error_logs",
        {"service.name": service_name, "log.min_severity": min_severity, "log.limit": limit},
    ):
        normalized_severity = min_severity.strip().upper()
        if normalized_severity not in _SEVERITY_ORDER:
            return ToolErrorEnvelope(
                error_code="INVALID_SEVERITY_FILTER",
                message=f"Unsupported min_severity '{min_severity}'.",
                recovery_hint=(
                    "Retry `query_recent_error_logs` with min_severity set to "
                    "'WARNING', 'ERROR', or 'CRITICAL'."
                ),
                retryable=True,
                suggested_values=["WARNING", "ERROR", "CRITICAL"],
            ).model_dump()

        try:
            payload = QueryRecentErrorLogsInput(
                service_name=service_name,
                min_severity=normalized_severity,  # type: ignore[arg-type]
                limit=limit,
            )
        except ValidationError as exc:
            return _validation_error("query_recent_error_logs", exc)

        canonical = payload.service_name.strip().lower()
        raw_entries = SYNTHETIC_LOGS.get(canonical)
        if raw_entries is None:
            return _unknown_service_error(payload.service_name)

        threshold = _SEVERITY_ORDER[payload.min_severity]
        filtered = [
            entry for entry in raw_entries if _SEVERITY_ORDER[entry["severity"]] >= threshold
        ][: payload.limit]

        redacted_entries: list[RedactedLogEntry] = []
        total_redactions = 0
        for entry in filtered:
            result = _DEFAULT_REDACTOR.redact_text(entry["message"])
            total_redactions += result.total_redactions
            redacted_entries.append(
                RedactedLogEntry(
                    timestamp=entry["timestamp"],
                    severity=entry["severity"],  # type: ignore[arg-type]
                    trace_id=entry["trace_id"],
                    error_code=entry["error_code"],
                    message=result.redacted_text,
                )
            )

        return QueryRecentErrorLogsOutput(
            service_name=canonical,
            min_severity=payload.min_severity,
            total_matched=len(redacted_entries),
            pii_redacted_count=total_redactions,
            entries=redacted_entries,
        ).model_dump()


def inspect_recent_deployments(
    service_name: str,
    limit: int = 5,
) -> dict[str, Any]:
    """Inspect recent deployment revisions and identify the last known good stable version.

    Use this tool to correlate an alert onset with a recent code or configuration rollout
    and to obtain the exact semantic version tag required if a rollback is recommended.

    Args:
        service_name: Canonical Acme Shop service slug (e.g., ``payment-gateway``).
        limit: Maximum number of deployment revisions to return (1 to 20). Defaults to 5.

    Returns:
        A JSON-serializable dict matching ``InspectRecentDeploymentsOutput`` containing
        ``active_version``, ``last_known_good_version``, and deployment change summaries,
        or ``ToolErrorEnvelope`` with recovery instructions if validation fails.
    """
    with traced_span(
        "tool.inspect_recent_deployments",
        {"service.name": service_name, "deployment.limit": limit},
    ):
        try:
            payload = InspectRecentDeploymentsInput(
                service_name=service_name,
                limit=limit,
            )
        except ValidationError as exc:
            return _validation_error("inspect_recent_deployments", exc)

        canonical = payload.service_name.strip().lower()
        revisions = SYNTHETIC_DEPLOYMENTS.get(canonical)
        if revisions is None:
            return _unknown_service_error(payload.service_name)

        sliced = [DeploymentRevision(**rev) for rev in revisions[: payload.limit]]
        active = next((r.version for r in sliced if r.status == "active"), sliced[0].version)
        last_good = next(
            (r.version for r in sliced if r.status == "previous_stable"),
            sliced[-1].version,
        )
        return InspectRecentDeploymentsOutput(
            service_name=canonical,
            active_version=active,
            last_known_good_version=last_good,
            deployments=sliced,
        ).model_dump()
