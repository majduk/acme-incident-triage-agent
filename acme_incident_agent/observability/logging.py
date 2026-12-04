"""Structured JSON logging powered by structlog with automatic PII redaction.

Emits Cloud Logging compatible JSON fields (`severity`, `timestamp`, `event`,
`trace_id`, `span_id`) and scrubs every event field via ``PIIRedactor`` before output.
"""

from __future__ import annotations

import logging
import sys
from typing import Any, TextIO

import structlog
from opentelemetry import trace

from acme_incident_agent.observability.pii_redactor import PIIRedactor


def _add_cloud_logging_severity(
    _logger: Any, method_name: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    """Mirror structlog level into Google Cloud Logging's uppercase ``severity`` field."""
    event_dict["severity"] = method_name.upper()
    return event_dict


def _inject_otel_trace_context(
    _logger: Any, _method_name: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    """Attach active OpenTelemetry trace_id and span_id for log-trace correlation."""
    span = trace.get_current_span()
    span_ctx = span.get_span_context() if span else None
    if span_ctx and span_ctx.is_valid:
        event_dict.setdefault("trace_id", format(span_ctx.trace_id, "032x"))
        event_dict.setdefault("span_id", format(span_ctx.span_id, "016x"))
    return event_dict


def _build_pii_scrubbing_processor(redactor: PIIRedactor) -> Any:
    """Create a structlog processor that scrubs sensitive values from all log keys."""

    def _processor(
        _logger: Any, _method_name: str, event_dict: dict[str, Any]
    ) -> dict[str, Any]:
        return redactor.redact_value(event_dict)

    return _processor


def configure_structured_logging(
    *,
    level: str = "INFO",
    stream: TextIO | None = None,
    redactor: PIIRedactor | None = None,
) -> structlog.stdlib.BoundLogger:
    """Configure process-wide structured JSON logging with PII scrubbing."""
    active_redactor = redactor or PIIRedactor()
    target_stream = stream or sys.stdout
    numeric_level = getattr(logging, level.upper(), logging.INFO)

    shared_processors: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        _add_cloud_logging_severity,
        _inject_otel_trace_context,
        _build_pii_scrubbing_processor(active_redactor),
    ]

    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared_processors,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            structlog.processors.JSONRenderer(sort_keys=True),
        ],
    )
    handler = logging.StreamHandler(target_stream)
    handler.setFormatter(formatter)
    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(numeric_level)

    structlog.configure(
        processors=[
            *shared_processors,
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(sort_keys=True),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(numeric_level),
        logger_factory=structlog.PrintLoggerFactory(file=target_stream),
        cache_logger_on_first_use=False,
    )
    return structlog.get_logger("acme_incident_agent")


def get_logger(name: str = "acme_incident_agent") -> Any:
    """Return a bound structured logger instance."""
    return structlog.get_logger(name)
