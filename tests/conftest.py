"""Shared pytest fixtures and deterministic FakeLlm helper for ADK 2.x tests."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

import pytest
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.genai import types
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from pydantic import PrivateAttr

from acme_incident_agent.memory.runbook_vector_store import PersistentKnowledgeStore
from acme_incident_agent.observability.pii_redactor import PIIRedactor
from acme_incident_agent.observability.tracing import configure_tracing
from acme_incident_agent.tools.runbook_tools import configure_knowledge_store


class FakeLlm(BaseLlm):
    """Minimal deterministic ``BaseLlm`` emitting scripted text or function-call turns."""

    _scripted: list[types.Content] = PrivateAttr(default_factory=list)
    _requests: list[LlmRequest] = PrivateAttr(default_factory=list)

    def __init__(self, *, responses: list[str | types.Content], model: str = "fake-gemini") -> None:
        super().__init__(model=model)
        normalized: list[types.Content] = []
        for item in responses:
            if isinstance(item, str):
                normalized.append(types.Content(role="model", parts=[types.Part(text=item)]))
            else:
                normalized.append(item)
        self._scripted = normalized
        self._requests = []

    @property
    def requests(self) -> list[LlmRequest]:
        return self._requests

    async def generate_content_async(
        self, llm_request: LlmRequest, stream: bool = False
    ) -> AsyncGenerator[LlmResponse, None]:
        self._requests.append(llm_request)
        content = (
            self._scripted.pop(0)
            if self._scripted
            else types.Content(role="model", parts=[types.Part(text="done")])
        )
        yield LlmResponse(content=content)


def extract_node_name(event: Any) -> str | None:
    """Parse ``'workflow@1/node@1'`` -> ``'node'`` from an ADK workflow event."""
    node_info = getattr(event, "node_info", None)
    if not node_info or not getattr(node_info, "path", None):
        return None
    return str(node_info.path).split("/")[-1].split("@")[0]


@pytest.fixture
def temp_knowledge_store(tmp_path: Path) -> PersistentKnowledgeStore:
    """Provide an isolated SQLite-backed ``PersistentKnowledgeStore`` per test."""
    store = PersistentKnowledgeStore(
        db_path=tmp_path / "memory.db",
        redactor=PIIRedactor(),
    )
    configure_knowledge_store(store)
    return store


@pytest.fixture
def span_exporter() -> InMemorySpanExporter:
    """Configure an isolated OpenTelemetry ``InMemorySpanExporter`` for tracing assertions."""
    exporter = InMemorySpanExporter()
    configure_tracing(exporter=exporter)
    return exporter
