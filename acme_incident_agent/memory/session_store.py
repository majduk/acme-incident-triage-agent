"""Persistent session and long-term memory service factories for Google ADK.

Supports:
- ``sqlite`` (default local): ``DatabaseSessionService`` backed by SQLite + ``aiosqlite``.
- ``postgres`` (Cloud SQL): ``DatabaseSessionService`` backed by PostgreSQL + ``asyncpg``.
- ``vertex`` (Vertex AI Agent Engine): ``VertexAiSessionService`` + ``VertexAiMemoryBankService``.
- ``memory`` (ephemeral unit tests): ``InMemorySessionService`` + ``InMemoryMemoryService``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from google.adk.memory import InMemoryMemoryService, VertexAiMemoryBankService
from google.adk.sessions import (
    BaseSessionService,
    DatabaseSessionService,
    InMemorySessionService,
    VertexAiSessionService,
)

from acme_incident_agent.config import AgentSettings


def create_session_service(
    settings: AgentSettings,
    *,
    agent_engine_id: str | None = None,
) -> BaseSessionService:
    """Instantiate the configured ADK session service for cross-turn persistence."""
    if settings.session_backend == "memory":
        return InMemorySessionService()

    if settings.session_backend == "vertex":
        return VertexAiSessionService(
            project=settings.google_cloud_project,
            location=settings.google_cloud_location,
            agent_engine_id=agent_engine_id,
        )

    db_url = settings.session_db_url
    if db_url.startswith("sqlite") and ":memory:" not in db_url:
        # Ensure parent directory exists for file-backed SQLite databases.
        raw_path = db_url.split("///", maxsplit=1)[-1]
        Path(raw_path).parent.mkdir(parents=True, exist_ok=True)
    return DatabaseSessionService(db_url=db_url)


def create_memory_service(
    settings: AgentSettings,
    *,
    agent_engine_id: str | None = None,
) -> Any:
    """Instantiate Vertex AI Memory Bank when in Vertex mode, else InMemoryMemoryService."""
    if settings.session_backend == "vertex" and agent_engine_id:
        return VertexAiMemoryBankService(
            project=settings.google_cloud_project,
            location=settings.google_cloud_location,
            agent_engine_id=agent_engine_id,
        )
    return InMemoryMemoryService()
