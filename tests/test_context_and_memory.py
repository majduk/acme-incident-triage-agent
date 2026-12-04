"""Tests for Rubric Category 2: Context & Memory."""

from __future__ import annotations

import time
from pathlib import Path

from google.adk.sessions import DatabaseSessionService
from google.genai import types

from acme_incident_agent.config import AgentSettings
from acme_incident_agent.data.synthetic_catalog import VALID_SERVICES
from acme_incident_agent.memory.async_memory_worker import (
    AsyncMemoryConsolidator,
    MemoryConsolidationJob,
)
from acme_incident_agent.memory.compaction import (
    build_context_cache_config,
    build_context_filter_plugin,
    build_events_compaction_config,
    compact_contents_to_token_budget,
)
from acme_incident_agent.memory.runbook_vector_store import PersistentKnowledgeStore
from acme_incident_agent.memory.session_store import create_session_service
from acme_incident_agent.prompts import AGENT_CONSTITUTION


def test_system_instruction_constitution_covers_domain_and_safety() -> None:
    for service in VALID_SERVICES:
        assert service in AGENT_CONSTITUTION
    for level in ("SEV1", "SEV2", "SEV3", "SEV4"):
        assert level in AGENT_CONSTITUTION
    assert "Zero Autonomous Production Mutation" in AGENT_CONSTITUTION
    assert "Untrusted Data Isolation" in AGENT_CONSTITUTION
    assert "PII & Secret Protection" in AGENT_CONSTITUTION
    assert "recovery_hint" in AGENT_CONSTITUTION


def test_history_compaction_config_and_token_budget_sliding_window() -> None:
    settings = AgentSettings(
        compaction_interval=4,
        compaction_overlap_size=1,
        context_window_max_invocations=5,
        context_max_tokens=512,
        enable_context_cache=True,
    )
    compaction_cfg = build_events_compaction_config(settings, attach_llm_summarizer=True)
    assert compaction_cfg.compaction_interval == 4
    assert compaction_cfg.overlap_size == 1
    assert compaction_cfg.summarizer is not None

    cache_cfg = build_context_cache_config(settings)
    assert cache_cfg is not None
    assert cache_cfg.ttl_seconds == 1800

    filter_plugin = build_context_filter_plugin(settings)
    assert filter_plugin.name == "acme_context_compaction_filter"

    # Build 12 verbose turns that exceed the 200-token budget.
    turns = [
        types.Content(
            role="user" if i % 2 == 0 else "model",
            parts=[types.Part(text=f"Turn {i}: " + ("telemetry_signal " * 25))],
        )
        for i in range(12)
    ]
    compacted, report = compact_contents_to_token_budget(turns, max_tokens=200, keep_recent=3)
    assert report.compacted_messages > 0
    assert report.estimated_tokens_after < report.estimated_tokens_before
    assert "Turn 0:" in (compacted[0].parts[0].text or "")
    assert "Compacted" in (compacted[1].parts[0].text or "")
    assert "Turn 11:" in (compacted[-1].parts[0].text or "")


async def test_persistent_database_session_service_survives_restart(tmp_path: Path) -> None:
    db_file = tmp_path / "sessions.db"
    settings = AgentSettings(
        session_backend="sqlite",
        session_db_url=f"sqlite+aiosqlite:///{db_file}",
    )
    service_one = create_session_service(settings)
    assert isinstance(service_one, DatabaseSessionService)

    created = await service_one.create_session(
        app_name="acme_persistence_test",
        user_id="sre-1",
        state={"active_service": "checkout-api", "severity": "SEV1"},
    )
    await service_one.close()

    # Re-open a brand-new DatabaseSessionService pointing at the same SQLite file.
    service_two = create_session_service(settings)
    reloaded = await service_two.get_session(
        app_name="acme_persistence_test",
        user_id="sre-1",
        session_id=created.id,
    )
    await service_two.close()

    assert reloaded is not None
    assert reloaded.state["active_service"] == "checkout-api"
    assert reloaded.state["severity"] == "SEV1"


def test_persistent_vector_store_persists_and_redacts_pii(tmp_path: Path) -> None:
    db_path = tmp_path / "knowledge.db"
    store_one = PersistentKnowledgeStore(db_path=db_path)
    backend, runbooks = store_one.search_runbooks(
        "DB_POOL_TIMEOUT 503 checkout", service_name="checkout-api"
    )
    assert backend == "sqlite_vector"
    assert runbooks[0]["runbook_id"] == "RB-101"

    saved = store_one.save_incident_memory(
        incident_id="INC-2026-999",
        service_name="checkout-api",
        severity="SEV1",
        summary="Reported by jordan.lee@example.com from 192.0.2.42 during spike.",
        root_cause="Synthetic cache stampede on pool.",
        resolution="Rolled back release after SRE approval.",
    )
    assert "jordan.lee@example.com" not in saved["summary"]
    assert "192.0.2.42" not in saved["summary"]

    # Re-open store from disk to verify persistence across process restarts.
    store_two = PersistentKnowledgeStore(db_path=db_path)
    hits = store_two.search_past_incidents("cache stampede", service_name="checkout-api")
    assert any(hit["incident_id"] == "INC-2026-999" for hit in hits)


async def test_async_memory_consolidation_is_non_blocking(tmp_path: Path) -> None:
    store = PersistentKnowledgeStore(db_path=tmp_path / "async_mem.db")
    initial_count = store.count_incident_memories()
    worker = AsyncMemoryConsolidator(store, simulated_delay_seconds=0.15)

    start = time.perf_counter()
    worker.schedule_consolidation(
        MemoryConsolidationJob(
            incident_id="INC-ASYNC-001",
            service_name="inventory-service",
            severity="SEV2",
            summary="Contact demo.user@example.com saw flash-sale latency.",
            root_cause="Replica saturation on 2 pods.",
            resolution="Scaled replicas to 5.",
            session_id="sess-async-1",
        )
    )
    elapsed = time.perf_counter() - start
    # Scheduling returns immediately without waiting on the 150ms simulated background write.
    assert elapsed < 0.08
    assert worker.pending_count == 1

    await worker.flush(timeout=5.0)
    assert worker.pending_count == 0
    assert worker.completed_count == 1
    assert store.count_incident_memories() == initial_count + 1

    hits = store.search_past_incidents("flash-sale latency", service_name="inventory-service")
    match = next(h for h in hits if h["incident_id"] == "INC-ASYNC-001")
    assert "demo.user@example.com" not in match["summary"]
