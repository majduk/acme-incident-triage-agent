"""Knowledge retrieval tools backed by persistent SQLite vector search / Vertex AI Search."""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from acme_incident_agent.config import get_settings
from acme_incident_agent.memory.runbook_vector_store import PersistentKnowledgeStore
from acme_incident_agent.observability.tracing import traced_span
from acme_incident_agent.schemas import (
    LookupPastIncidentsInput,
    LookupPastIncidentsOutput,
    PastIncidentRecord,
    RunbookMatch,
    SearchIncidentRunbooksInput,
    SearchIncidentRunbooksOutput,
    ToolErrorEnvelope,
)

_KNOWLEDGE_STORE: PersistentKnowledgeStore | None = None


def configure_knowledge_store(store: PersistentKnowledgeStore) -> None:
    """Inject a specific ``PersistentKnowledgeStore`` instance (used by startup & tests)."""
    global _KNOWLEDGE_STORE
    _KNOWLEDGE_STORE = store


def get_knowledge_store() -> PersistentKnowledgeStore:
    """Return the active persistent knowledge store, lazily initializing from settings."""
    global _KNOWLEDGE_STORE
    if _KNOWLEDGE_STORE is None:
        settings = get_settings()
        _KNOWLEDGE_STORE = PersistentKnowledgeStore(
            db_path=settings.memory_db_path,
            project_id=settings.google_cloud_project,
            vertex_search_data_store_id=settings.vertex_search_data_store_id,
        )
    return _KNOWLEDGE_STORE


def search_incident_runbooks(
    query: str,
    service_name: str | None = None,
    top_k: int = 3,
) -> dict[str, Any]:
    """Search operational SRE runbooks using persistent vector similarity or Vertex AI Search.

    Use this tool after gathering telemetry symptoms to retrieve approved diagnostic steps,
    mitigation guidance, and rollback command templates for an Acme Shop incident.

    Args:
        query: Natural-language description of symptoms, error codes (e.g., ``DB_POOL_TIMEOUT``),
            or service behavior. Minimum 3 characters, maximum 300 characters.
        service_name: Optional canonical service slug to boost ranking for that service.
        top_k: Maximum number of matching runbooks to return (1 to 10). Defaults to 3.

    Returns:
        A JSON-serializable dict matching ``SearchIncidentRunbooksOutput`` with ranked runbook
        IDs, similarity scores, and executable guidance, or ``ToolErrorEnvelope`` on invalid input.
    """
    with traced_span(
        "tool.search_incident_runbooks",
        {
            "search.query_len": len(query),
            "service.name": service_name or "any",
            "search.top_k": top_k,
        },
    ):
        try:
            payload = SearchIncidentRunbooksInput(
                query=query,
                service_name=service_name,
                top_k=top_k,
            )
        except ValidationError as exc:
            first = exc.errors()[0]
            return ToolErrorEnvelope(
                error_code="INVALID_SEARCH_QUERY",
                message=f"Runbook search validation failed: {first.get('msg')}.",
                recovery_hint=(
                    "Provide a descriptive `query` of at least 3 characters (for example an error "
                    "code like 'DB_POOL_TIMEOUT' or symptom like '503 latency spike') and ensure "
                    "`top_k` is between 1 and 10."
                ),
                retryable=True,
            ).model_dump()

        store = get_knowledge_store()
        backend, hits = store.search_runbooks(
            payload.query,
            service_name=payload.service_name,
            top_k=payload.top_k,
        )
        return SearchIncidentRunbooksOutput(
            query=payload.query,
            backend=backend,  # type: ignore[arg-type]
            matches=[RunbookMatch(**hit) for hit in hits],
        ).model_dump()


def lookup_past_incidents(
    query: str,
    service_name: str | None = None,
    top_k: int = 3,
) -> dict[str, Any]:
    """Retrieve similar historical incidents and postmortem resolutions from persistent memory.

    Use this tool to check whether a current outage matches a known recurring failure mode
    and verify how on-call engineers previously resolved it.

    Args:
        query: Symptoms, error codes, or root-cause keywords (3 to 300 characters).
        service_name: Optional canonical Acme Shop service slug to narrow lookup.
        top_k: Maximum number of past incident records to return (1 to 10). Defaults to 3.

    Returns:
        A JSON-serializable dict matching ``LookupPastIncidentsOutput`` containing ranked
        ``PastIncidentRecord`` items, or ``ToolErrorEnvelope`` with recovery hints on error.
    """
    with traced_span(
        "tool.lookup_past_incidents",
        {
            "search.query_len": len(query),
            "service.name": service_name or "any",
            "search.top_k": top_k,
        },
    ):
        try:
            payload = LookupPastIncidentsInput(
                query=query,
                service_name=service_name,
                top_k=top_k,
            )
        except ValidationError as exc:
            first = exc.errors()[0]
            return ToolErrorEnvelope(
                error_code="INVALID_MEMORY_QUERY",
                message=f"Past incident lookup validation failed: {first.get('msg')}.",
                recovery_hint=(
                    "Supply a non-empty `query` (3-300 characters) and `top_k` in [1, 10]."
                ),
                retryable=True,
            ).model_dump()

        store = get_knowledge_store()
        hits = store.search_past_incidents(
            payload.query,
            service_name=payload.service_name,
            top_k=payload.top_k,
        )
        return LookupPastIncidentsOutput(
            query=payload.query,
            matches=[PastIncidentRecord(**hit) for hit in hits],
        ).model_dump()
