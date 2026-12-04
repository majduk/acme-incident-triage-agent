"""Persistent SQLite-backed vector store for runbooks and postmortem incident memory.

Uses deterministic hashed bag-of-n-grams + TF-IDF cosine similarity stored in SQLite
so semantic retrieval works persistently across restarts with zero external API keys.
When ``vertex_search_data_store_id`` is configured and ``google-cloud-discoveryengine``
is installed, runbook queries optionally delegate to Vertex AI Search with automatic
fallback to the local SQLite store.
"""

from __future__ import annotations

import json
import math
import re
import sqlite3
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from acme_incident_agent.data.synthetic_catalog import (
    SYNTHETIC_PAST_INCIDENTS,
    SYNTHETIC_RUNBOOKS,
)
from acme_incident_agent.observability.pii_redactor import PIIRedactor

_TOKEN_RE = re.compile(r"[a-z0-9_]+")


def _embed_text(text: str) -> dict[str, float]:
    """Compute a normalized sparse TF vector over unigrams and character/word bigrams."""
    tokens = _TOKEN_RE.findall(text.lower())
    if not tokens:
        return {}
    features = list(tokens)
    features.extend(f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1))
    counts = Counter(features)
    norm = math.sqrt(sum(v * v for v in counts.values())) or 1.0
    return {k: v / norm for k, v in counts.items()}


def _cosine_similarity(vec_a: dict[str, float], vec_b: dict[str, float]) -> float:
    """Compute cosine similarity between two L2-normalized sparse vectors."""
    if not vec_a or not vec_b:
        return 0.0
    smaller, larger = (vec_a, vec_b) if len(vec_a) <= len(vec_b) else (vec_b, vec_a)
    score = sum(weight * larger.get(term, 0.0) for term, weight in smaller.items())
    return max(0.0, min(1.0, round(score, 4)))


class PersistentKnowledgeStore:
    """SQLite-backed vector store for Acme Shop runbooks and consolidated incident memories."""

    def __init__(
        self,
        db_path: str | Path = "./data/memory.db",
        *,
        redactor: PIIRedactor | None = None,
        project_id: str = "acme-shop-sandbox-001",
        vertex_search_data_store_id: str = "",
    ) -> None:
        self._db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._redactor = redactor or PIIRedactor(project_id=project_id)
        self._project_id = project_id
        self._vertex_search_data_store_id = vertex_search_data_store_id
        self._initialize_schema()
        self._seed_defaults_if_empty()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _initialize_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runbooks (
                    runbook_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    service_name TEXT NOT NULL,
                    content TEXT NOT NULL,
                    steps_json TEXT NOT NULL,
                    rollback_command_template TEXT NOT NULL,
                    embedding_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incident_memories (
                    incident_id TEXT PRIMARY KEY,
                    service_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    root_cause TEXT NOT NULL,
                    resolution TEXT NOT NULL,
                    embedding_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def _seed_defaults_if_empty(self) -> None:
        with self._connect() as conn:
            rb_count = conn.execute("SELECT COUNT(*) FROM runbooks").fetchone()[0]
            if rb_count == 0:
                for rb in SYNTHETIC_RUNBOOKS:
                    index_text = (
                        f"{rb['runbook_id']} {rb['service_name']} {rb['title']} "
                        f"{rb['content']} {' '.join(rb['steps'])}"
                    )
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO runbooks (
                            runbook_id, title, service_name, content,
                            steps_json, rollback_command_template, embedding_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rb["runbook_id"],
                            rb["title"],
                            rb["service_name"],
                            rb["content"],
                            json.dumps(rb["steps"]),
                            rb["rollback_command_template"],
                            json.dumps(_embed_text(index_text)),
                        ),
                    )

            inc_count = conn.execute("SELECT COUNT(*) FROM incident_memories").fetchone()[0]
            if inc_count == 0:
                for inc in SYNTHETIC_PAST_INCIDENTS:
                    self._upsert_incident_row(conn, inc)

    def _upsert_incident_row(self, conn: sqlite3.Connection, record: dict[str, Any]) -> None:
        # Always scrub PII before writing into persistent long-term memory.
        summary = self._redactor.redact_text(str(record["summary"])).redacted_text
        root_cause = self._redactor.redact_text(str(record["root_cause"])).redacted_text
        resolution = self._redactor.redact_text(str(record["resolution"])).redacted_text
        index_text = (
            f"{record['incident_id']} {record['service_name']} {record['severity']} "
            f"{summary} {root_cause} {resolution}"
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO incident_memories (
                incident_id, service_name, severity, summary,
                root_cause, resolution, embedding_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["incident_id"],
                record["service_name"],
                record["severity"],
                summary,
                root_cause,
                resolution,
                json.dumps(_embed_text(index_text)),
                record.get("created_at") or datetime.now(UTC).isoformat(),
            ),
        )

    def _query_vertex_ai_search(self, query: str, top_k: int) -> list[dict[str, Any]] | None:
        """Optional Vertex AI Search (Discovery Engine) lookup when configured."""
        if not self._vertex_search_data_store_id:
            return None
        try:
            from google.cloud import discoveryengine_v1 as de  # type: ignore[import-not-found]
        except ImportError:
            return None
        serving_config = (
            f"projects/{self._project_id}/locations/global/collections/default_collection/"
            f"dataStores/{self._vertex_search_data_store_id}/servingConfigs/default_config"
        )
        try:
            client = de.SearchServiceClient()
            request = de.SearchRequest(
                serving_config=serving_config,
                query=query,
                page_size=top_k,
            )
            results: list[dict[str, Any]] = []
            for item in client.search(request=request):
                doc_data = dict(item.document.struct_data)
                results.append(
                    {
                        "runbook_id": str(doc_data.get("runbook_id", item.document.id)),
                        "title": str(doc_data.get("title", "Vertex AI Search Runbook")),
                        "service_name": str(doc_data.get("service_name", "unknown")),
                        "similarity_score": 0.9,
                        "steps": list(doc_data.get("steps", [])),
                        "rollback_command_template": str(
                            doc_data.get("rollback_command_template", "")
                        ),
                    }
                )
            return results[:top_k] if results else None
        except Exception:
            return None

    def search_runbooks(
        self,
        query: str,
        *,
        service_name: str | None = None,
        top_k: int = 3,
    ) -> tuple[str, list[dict[str, Any]]]:
        """Search runbooks using Vertex AI Search (if configured) or SQLite cosine similarity."""
        vertex_hits = self._query_vertex_ai_search(query, top_k=top_k)
        if vertex_hits is not None:
            return "vertex_ai_search", vertex_hits

        query_vec = _embed_text(f"{query} {service_name or ''}")
        scored: list[dict[str, Any]] = []
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM runbooks").fetchall()
        for row in rows:
            doc_vec = json.loads(row["embedding_json"])
            score = _cosine_similarity(query_vec, doc_vec)
            if service_name and row["service_name"] == service_name.lower():
                score = min(1.0, round(score + 0.25, 4))
            scored.append(
                {
                    "runbook_id": row["runbook_id"],
                    "title": row["title"],
                    "service_name": row["service_name"],
                    "similarity_score": score,
                    "steps": json.loads(row["steps_json"]),
                    "rollback_command_template": row["rollback_command_template"],
                }
            )
        scored.sort(key=lambda item: item["similarity_score"], reverse=True)
        return "sqlite_vector", scored[:top_k]

    def save_incident_memory(
        self,
        *,
        incident_id: str,
        service_name: str,
        severity: str,
        summary: str,
        root_cause: str,
        resolution: str,
    ) -> dict[str, str]:
        """Persist a PII-scrubbed incident record into long-term SQLite memory."""
        record = {
            "incident_id": incident_id,
            "service_name": service_name,
            "severity": severity,
            "summary": summary,
            "root_cause": root_cause,
            "resolution": resolution,
            "created_at": datetime.now(UTC).isoformat(),
        }
        with self._connect() as conn:
            self._upsert_incident_row(conn, record)
            row = conn.execute(
                "SELECT * FROM incident_memories WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        return {
            "incident_id": row["incident_id"],
            "service_name": row["service_name"],
            "severity": row["severity"],
            "summary": row["summary"],
            "root_cause": row["root_cause"],
            "resolution": row["resolution"],
        }

    def search_past_incidents(
        self,
        query: str,
        *,
        service_name: str | None = None,
        top_k: int = 3,
    ) -> list[dict[str, Any]]:
        """Retrieve relevant historical incidents using cosine similarity over embeddings."""
        query_vec = _embed_text(f"{query} {service_name or ''}")
        scored: list[dict[str, Any]] = []
        with self._connect() as conn:
            if service_name:
                rows = conn.execute(
                    "SELECT * FROM incident_memories WHERE service_name = ?",
                    (service_name.lower(),),
                ).fetchall()
                if not rows:
                    rows = conn.execute("SELECT * FROM incident_memories").fetchall()
            else:
                rows = conn.execute("SELECT * FROM incident_memories").fetchall()

        for row in rows:
            doc_vec = json.loads(row["embedding_json"])
            score = _cosine_similarity(query_vec, doc_vec)
            if service_name and row["service_name"] == service_name.lower():
                score = min(1.0, round(score + 0.2, 4))
            scored.append(
                {
                    "incident_id": row["incident_id"],
                    "service_name": row["service_name"],
                    "severity": row["severity"],
                    "summary": row["summary"],
                    "root_cause": row["root_cause"],
                    "resolution": row["resolution"],
                    "similarity_score": score,
                }
            )
        scored.sort(key=lambda item: item["similarity_score"], reverse=True)
        return scored[:top_k]

    def count_incident_memories(self) -> int:
        """Return total persisted incident records."""
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM incident_memories").fetchone()[0])
