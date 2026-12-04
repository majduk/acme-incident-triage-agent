"""Application configuration and strategic model routing registry."""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from typing import Literal

from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class TaskComplexity(StrEnum):
    """Task complexity tiers mapped to cost/latency-appropriate Gemini models."""

    ROUTING = "routing"
    EVIDENCE_COLLECTION = "evidence_collection"
    COMPACTION = "compaction"
    ROOT_CAUSE_ANALYSIS = "root_cause_analysis"
    REMEDIATION_PLANNING = "remediation_planning"
    SELF_EVAL_CRITIC = "self_eval_critic"


class ModelRouteDecision(BaseModel):
    """Explicit record describing which model handles a task tier and why."""

    tier: TaskComplexity
    model_name: str
    temperature: float = Field(ge=0.0, le=1.0)
    max_output_tokens: int = Field(gt=0)
    rationale: str


class AgentSettings(BaseSettings):
    """Environment-driven settings with safe synthetic defaults and no secrets."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: Literal["local", "staging", "prod"] = "local"
    app_name: str = "acme_incident_triage"

    google_genai_use_vertexai: bool = False
    google_cloud_project: str = "acme-shop-sandbox-001"
    google_cloud_location: str = "us-central1"

    # Strategic model routing defaults
    fast_model: str = "gemini-2.5-flash"
    reasoning_model: str = "gemini-2.5-pro"

    # Secret Manager (no secret values are stored in Settings fields)
    use_secret_manager: bool = False
    gemini_api_key_secret_name: str = "acme-agent-gemini-api-key"  # noqa: S105 (Secret Manager ID)

    # Persistent sessions & vector memory
    session_backend: Literal["sqlite", "postgres", "vertex", "memory"] = "sqlite"
    session_db_url: str = "sqlite+aiosqlite:///./data/sessions.db"
    memory_db_path: str = "./data/memory.db"
    vertex_search_data_store_id: str = ""

    # History compaction & context caching
    compaction_interval: int = Field(default=4, ge=1)
    compaction_overlap_size: int = Field(default=1, ge=0)
    context_window_max_invocations: int = Field(default=6, ge=1)
    context_max_tokens: int = Field(default=12000, ge=512)
    enable_context_cache: bool = False

    # Observability & PII redaction
    log_level: str = "INFO"
    enable_cloud_logging: bool = False
    enable_cloud_trace: bool = False
    otel_exporter_otlp_endpoint: str = ""
    enable_cloud_dlp: bool = False

    # Guardrails & quality controls
    enable_model_armor: bool = False
    model_armor_template_id: str = ""
    max_auto_scale_replicas: int = Field(default=6, ge=1, le=50)
    max_critic_iterations: int = Field(default=2, ge=1, le=5)
    min_quality_score: float = Field(default=0.80, ge=0.0, le=1.0)


class ModelRouter:
    """Routes sub-agent tasks to Flash (fast/low-cost) or Pro (deep reasoning)."""

    def __init__(self, settings: AgentSettings) -> None:
        self._settings = settings

    def route(self, tier: TaskComplexity) -> ModelRouteDecision:
        """Select model, temperature, and token budget for the requested tier."""
        if tier in (
            TaskComplexity.ROUTING,
            TaskComplexity.EVIDENCE_COLLECTION,
            TaskComplexity.COMPACTION,
        ):
            return ModelRouteDecision(
                tier=tier,
                model_name=self._settings.fast_model,
                temperature=0.1,
                max_output_tokens=1024,
                rationale=(
                    "Low-latency, high-throughput tier suited for triage classification, "
                    "parallel tool calling, and sliding-window history summarization."
                ),
            )
        return ModelRouteDecision(
            tier=tier,
            model_name=self._settings.reasoning_model,
            temperature=0.2,
            max_output_tokens=2048,
            rationale=(
                "High-reasoning tier required for correlating multi-signal telemetry, "
                "authoring safe remediation plans, and performing self-evaluation critique."
            ),
        )

    def route_for_severity(self, severity: str, signal_count: int = 1) -> ModelRouteDecision:
        """Dynamically escalate model selection based on incident severity and complexity."""
        normalized = severity.strip().upper()
        if normalized in {"SEV1", "SEV2", "P1", "P2"} or signal_count >= 3:
            return self.route(TaskComplexity.ROOT_CAUSE_ANALYSIS)
        return self.route(TaskComplexity.EVIDENCE_COLLECTION)


@lru_cache(maxsize=1)
def get_settings() -> AgentSettings:
    """Return cached application settings."""
    return AgentSettings()
