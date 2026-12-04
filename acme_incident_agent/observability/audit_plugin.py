"""ADK BasePlugin capturing Intent vs. Outcome audit logs and OpenTelemetry spans."""

from __future__ import annotations

import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from google.adk.agents.callback_context import CallbackContext
from google.adk.agents.invocation_context import InvocationContext
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools import BaseTool, ToolContext
from google.genai import types
from opentelemetry.trace import Span, Status, StatusCode

from acme_incident_agent.memory.async_memory_worker import AsyncMemoryConsolidator
from acme_incident_agent.observability.logging import get_logger
from acme_incident_agent.observability.pii_redactor import PIIRedactor
from acme_incident_agent.observability.tracing import get_tracer


@dataclass(frozen=True)
class AuditRecord:
    """Paired intent or outcome audit record emitted for every model and tool action."""

    action_id: str
    phase: str  # "intent" | "outcome"
    kind: str  # "run" | "model" | "tool"
    target: str
    agent_name: str
    session_id: str
    status: str
    duration_ms: float | None = None
    payload: dict[str, Any] = field(default_factory=dict)


class IntentOutcomeAuditPlugin(BasePlugin):
    """Logs explicit intent before execution and actual outcome after, linked by OTel spans."""

    def __init__(
        self,
        *,
        redactor: PIIRedactor | None = None,
        async_memory: AsyncMemoryConsolidator | None = None,
        max_records: int = 500,
        name: str = "intent_outcome_audit_plugin",
    ) -> None:
        super().__init__(name=name)
        self._redactor = redactor or PIIRedactor()
        self._async_memory = async_memory
        self._logger = get_logger("acme_incident_agent.audit")
        self._records: deque[AuditRecord] = deque(maxlen=max_records)
        self._active_tool_calls: dict[str, tuple[str, float, Span]] = {}
        self._active_model_calls: dict[str, tuple[str, float, Span]] = {}
        self._active_runs: dict[str, tuple[str, float, Span]] = {}

    @property
    def records(self) -> list[AuditRecord]:
        """Return a snapshot list of captured PII-redacted intent/outcome audit records."""
        return list(self._records)

    def clear_records(self) -> None:
        """Reset the in-memory audit buffer (primarily for tests)."""
        self._records.clear()

    def _emit(self, record: AuditRecord) -> None:
        sanitized_payload = self._redactor.redact_value(record.payload)
        clean_record = AuditRecord(
            action_id=record.action_id,
            phase=record.phase,
            kind=record.kind,
            target=record.target,
            agent_name=record.agent_name,
            session_id=record.session_id,
            status=record.status,
            duration_ms=record.duration_ms,
            payload=sanitized_payload,
        )
        self._records.append(clean_record)
        self._logger.info(
            f"agent_{clean_record.kind}_{clean_record.phase}",
            action_id=clean_record.action_id,
            phase=clean_record.phase,
            kind=clean_record.kind,
            target=clean_record.target,
            agent_name=clean_record.agent_name,
            session_id=clean_record.session_id,
            status=clean_record.status,
            duration_ms=clean_record.duration_ms,
            details=clean_record.payload,
        )

    @staticmethod
    def _resolve_invocation_agent_name(invocation_context: InvocationContext) -> str:
        agent = getattr(invocation_context, "agent", None) or getattr(
            invocation_context, "root_agent", None
        )
        if agent is not None and getattr(agent, "name", None):
            return str(agent.name)
        return str(getattr(invocation_context, "app_name", "unknown") or "unknown")

    async def before_run_callback(
        self, *, invocation_context: InvocationContext
    ) -> types.Content | None:
        inv_id = invocation_context.invocation_id
        action_id = f"run-{uuid.uuid4().hex[:10]}"
        session_id = getattr(invocation_context.session, "id", "unknown")
        agent_name = self._resolve_invocation_agent_name(invocation_context)
        span = get_tracer().start_span(
            "adk.invocation",
            attributes={
                "adk.invocation_id": inv_id,
                "adk.session_id": session_id,
                "adk.agent_name": agent_name,
                "audit.action_id": action_id,
            },
        )
        self._active_runs[inv_id] = (action_id, time.perf_counter(), span)
        self._emit(
            AuditRecord(
                action_id=action_id,
                phase="intent",
                kind="run",
                target=agent_name,
                agent_name=agent_name,
                session_id=session_id,
                status="starting",
                payload={"invocation_id": inv_id},
            )
        )
        return None

    async def after_run_callback(
        self, *, invocation_context: InvocationContext
    ) -> None:
        inv_id = invocation_context.invocation_id
        session_id = getattr(invocation_context.session, "id", "unknown")
        agent_name = self._resolve_invocation_agent_name(invocation_context)
        entry = self._active_runs.pop(inv_id, None)
        action_id = entry[0] if entry else f"run-{uuid.uuid4().hex[:10]}"
        duration_ms = round((time.perf_counter() - entry[1]) * 1000.0, 2) if entry else None
        if entry:
            entry[2].set_attribute("audit.duration_ms", duration_ms or 0.0)
            entry[2].end()

        self._emit(
            AuditRecord(
                action_id=action_id,
                phase="outcome",
                kind="run",
                target=agent_name,
                agent_name=agent_name,
                session_id=session_id,
                status="completed",
                duration_ms=duration_ms,
                payload={"invocation_id": inv_id},
            )
        )

        # Non-blocking sync of session memory when memory_service & async worker are attached.
        if self._async_memory is not None and invocation_context.memory_service is not None:
            self._async_memory.schedule_adk_session_sync(
                invocation_context.memory_service,
                invocation_context.session,
            )

    async def before_model_callback(
        self, *, callback_context: CallbackContext, llm_request: LlmRequest
    ) -> LlmResponse | None:
        key = f"{callback_context.invocation_id}:{callback_context.agent_name}"
        action_id = f"llm-{uuid.uuid4().hex[:10]}"
        model_name = str(getattr(llm_request, "model", "unknown") or "unknown")
        session_id = getattr(getattr(callback_context, "session", None), "id", "unknown")
        span = get_tracer().start_span(
            "adk.model_call",
            attributes={
                "gen_ai.request.model": model_name,
                "adk.agent_name": callback_context.agent_name,
                "audit.action_id": action_id,
                "audit.phase": "intent",
            },
        )
        self._active_model_calls[key] = (action_id, time.perf_counter(), span)
        self._emit(
            AuditRecord(
                action_id=action_id,
                phase="intent",
                kind="model",
                target=model_name,
                agent_name=callback_context.agent_name,
                session_id=session_id,
                status="requesting_inference",
                payload={"content_count": len(llm_request.contents or [])},
            )
        )
        return None

    async def after_model_callback(
        self, *, callback_context: CallbackContext, llm_response: LlmResponse
    ) -> LlmResponse | None:
        key = f"{callback_context.invocation_id}:{callback_context.agent_name}"
        session_id = getattr(getattr(callback_context, "session", None), "id", "unknown")
        entry = self._active_model_calls.pop(key, None)
        action_id = entry[0] if entry else f"llm-{uuid.uuid4().hex[:10]}"
        duration_ms = round((time.perf_counter() - entry[1]) * 1000.0, 2) if entry else None

        parts = (llm_response.content.parts or []) if llm_response.content else []
        tool_calls = [p.function_call.name for p in parts if p.function_call]
        has_text = any(bool(p.text) for p in parts)
        outcome_status = "error" if llm_response.error_code else "succeeded"

        if entry:
            entry[2].set_attribute("audit.phase", "outcome")
            entry[2].set_attribute("audit.outcome_status", outcome_status)
            if llm_response.error_code:
                entry[2].set_status(Status(StatusCode.ERROR, str(llm_response.error_code)))
            entry[2].end()

        self._emit(
            AuditRecord(
                action_id=action_id,
                phase="outcome",
                kind="model",
                target=callback_context.agent_name,
                agent_name=callback_context.agent_name,
                session_id=session_id,
                status=outcome_status,
                duration_ms=duration_ms,
                payload={"has_text": has_text, "requested_tool_calls": tool_calls},
            )
        )
        return None

    async def before_tool_callback(
        self, *, tool: BaseTool, tool_args: dict[str, Any], tool_context: ToolContext
    ) -> dict[str, Any] | None:
        key = f"{tool_context.invocation_id}:{tool.name}"
        action_id = f"tool-{uuid.uuid4().hex[:10]}"
        session_id = getattr(getattr(tool_context, "session", None), "id", "unknown")
        redacted_args = self._redactor.redact_value(tool_args)
        span = get_tracer().start_span(
            f"adk.tool.{tool.name}",
            attributes={
                "tool.name": tool.name,
                "adk.agent_name": tool_context.agent_name,
                "audit.action_id": action_id,
                "audit.intent": f"invoke:{tool.name}",
            },
        )
        self._active_tool_calls[key] = (action_id, time.perf_counter(), span)
        self._emit(
            AuditRecord(
                action_id=action_id,
                phase="intent",
                kind="tool",
                target=tool.name,
                agent_name=tool_context.agent_name,
                session_id=session_id,
                status="intended",
                payload={"intended_args": redacted_args},
            )
        )
        return None

    async def after_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        result: dict[str, Any],
    ) -> dict[str, Any] | None:
        key = f"{tool_context.invocation_id}:{tool.name}"
        session_id = getattr(getattr(tool_context, "session", None), "id", "unknown")
        entry = self._active_tool_calls.pop(key, None)
        action_id = entry[0] if entry else f"tool-{uuid.uuid4().hex[:10]}"
        duration_ms = round((time.perf_counter() - entry[1]) * 1000.0, 2) if entry else None

        outcome_status = (
            str(result.get("status", "ok")) if isinstance(result, dict) else "completed"
        )
        error_code = result.get("error_code") if isinstance(result, dict) else None

        if entry:
            entry[2].set_attribute("audit.outcome_status", outcome_status)
            if outcome_status == "error":
                entry[2].set_status(Status(StatusCode.ERROR, str(error_code or "tool_error")))
            entry[2].end()

        self._emit(
            AuditRecord(
                action_id=action_id,
                phase="outcome",
                kind="tool",
                target=tool.name,
                agent_name=tool_context.agent_name,
                session_id=session_id,
                status=outcome_status,
                duration_ms=duration_ms,
                payload={
                    "error_code": error_code,
                    "result_keys": sorted(result.keys()) if isinstance(result, dict) else [],
                },
            )
        )
        return None

    async def on_tool_error_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        error: Exception,
    ) -> dict[str, Any] | None:
        key = f"{tool_context.invocation_id}:{tool.name}"
        session_id = getattr(getattr(tool_context, "session", None), "id", "unknown")
        entry = self._active_tool_calls.pop(key, None)
        action_id = entry[0] if entry else f"tool-{uuid.uuid4().hex[:10]}"
        duration_ms = round((time.perf_counter() - entry[1]) * 1000.0, 2) if entry else None

        if entry:
            entry[2].record_exception(error)
            entry[2].set_status(Status(StatusCode.ERROR, str(error)))
            entry[2].end()

        self._emit(
            AuditRecord(
                action_id=action_id,
                phase="outcome",
                kind="tool",
                target=tool.name,
                agent_name=tool_context.agent_name,
                session_id=session_id,
                status="exception",
                duration_ms=duration_ms,
                payload={"error_type": type(error).__name__, "error": str(error)},
            )
        )
        return None
