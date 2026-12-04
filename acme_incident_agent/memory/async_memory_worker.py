"""Non-blocking asynchronous memory consolidation worker.

Expensive post-turn memory generation (PII scrubbing, deduplication, embedding,
and persistence into SQLite / ADK MemoryService / Vertex AI Memory Bank) is
dispatched onto background ``asyncio.Task`` instances so the interactive user
response is never blocked.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any

from acme_incident_agent.memory.runbook_vector_store import PersistentKnowledgeStore
from acme_incident_agent.observability.logging import get_logger
from acme_incident_agent.observability.pii_redactor import PIIRedactor
from acme_incident_agent.observability.tracing import traced_span


@dataclass(frozen=True)
class MemoryConsolidationJob:
    """Payload scheduled for background long-term memory persistence."""

    incident_id: str
    service_name: str
    severity: str
    summary: str
    root_cause: str
    resolution: str
    session_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


class AsyncMemoryConsolidator:
    """Schedules memory consolidation asynchronously without blocking agent turns."""

    def __init__(
        self,
        knowledge_store: PersistentKnowledgeStore,
        *,
        redactor: PIIRedactor | None = None,
        simulated_delay_seconds: float = 0.0,
    ) -> None:
        self._store = knowledge_store
        self._redactor = redactor or PIIRedactor()
        self._simulated_delay_seconds = simulated_delay_seconds
        self._pending_tasks: set[asyncio.Task[dict[str, str]]] = set()
        self._completed_count = 0
        self._failed_count = 0
        self._logger = get_logger("acme_incident_agent.memory.async")

    @property
    def completed_count(self) -> int:
        return self._completed_count

    @property
    def failed_count(self) -> int:
        return self._failed_count

    @property
    def pending_count(self) -> int:
        return len(self._pending_tasks)

    def schedule_consolidation(
        self, job: MemoryConsolidationJob
    ) -> asyncio.Task[dict[str, str]]:
        """Enqueue a consolidation job as a non-blocking background ``asyncio.Task``."""
        task = asyncio.create_task(
            self._consolidate(job),
            name=f"memory-consolidate-{job.incident_id}",
        )
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)
        self._logger.info(
            "memory_consolidation_scheduled",
            incident_id=job.incident_id,
            service_name=job.service_name,
            session_id=job.session_id,
            pending_tasks=len(self._pending_tasks),
        )
        return task

    def schedule_adk_session_sync(
        self, memory_service: Any, session: Any
    ) -> asyncio.Task[None]:
        """Fire-and-forget sync of a completed ADK ``Session`` to ``BaseMemoryService``."""

        async def _sync() -> None:
            with traced_span(
                "memory.adk_session_sync",
                {"session.id": getattr(session, "id", "unknown")},
            ):
                if hasattr(memory_service, "add_session_to_memory"):
                    await memory_service.add_session_to_memory(session)
                    self._logger.info(
                        "adk_memory_bank_synced",
                        session_id=getattr(session, "id", "unknown"),
                    )

        task: asyncio.Task[Any] = asyncio.create_task(
            _sync(),
            name=f"adk-memory-sync-{getattr(session, 'id', 'session')}",
        )
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)
        return task

    async def _consolidate(self, job: MemoryConsolidationJob) -> dict[str, str]:
        """Redact PII, optionally yield for I/O, and write consolidated memory in background."""
        with traced_span(
            "memory.async_consolidate",
            {
                "incident.id": job.incident_id,
                "service.name": job.service_name,
                "incident.severity": job.severity,
            },
        ):
            try:
                if self._simulated_delay_seconds > 0:
                    await asyncio.sleep(self._simulated_delay_seconds)

                clean_summary = self._redactor.redact_text(job.summary).redacted_text
                clean_rca = self._redactor.redact_text(job.root_cause).redacted_text
                clean_resolution = self._redactor.redact_text(job.resolution).redacted_text

                saved = await asyncio.to_thread(
                    self._store.save_incident_memory,
                    incident_id=job.incident_id,
                    service_name=job.service_name,
                    severity=job.severity,
                    summary=clean_summary,
                    root_cause=clean_rca,
                    resolution=clean_resolution,
                )
                self._completed_count += 1
                self._logger.info(
                    "memory_consolidation_completed",
                    incident_id=job.incident_id,
                    service_name=job.service_name,
                    completed_count=self._completed_count,
                )
                return saved
            except Exception as exc:
                self._failed_count += 1
                self._logger.error(
                    "memory_consolidation_failed",
                    incident_id=job.incident_id,
                    error=str(exc),
                )
                raise

    async def flush(self, timeout: float = 10.0) -> None:
        """Await all currently scheduled background tasks (used during shutdown/tests)."""
        if not self._pending_tasks:
            return
        tasks = list(self._pending_tasks)
        await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=timeout)
