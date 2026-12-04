"""Context bloat management: ADK compaction, sliding windows, token budgeting, and caching.

Combines three Google ADK mechanisms:
1. ``EventsCompactionConfig`` (paired with ``LlmEventSummarizer`` on the fast Flash tier)
   to periodically summarize older session events into compact memory events.
2. ``ContextFilterPlugin`` with a deterministic token-budget sliding-window custom filter
   that preserves the initial incident prompt plus the newest turns within ``max_tokens``.
3. ``ContextCacheConfig`` (optional) to reuse static constitutional system instructions
   and runbook prefixes via Vertex AI / Gemini context caching.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from google.adk.agents.context_cache_config import ContextCacheConfig
from google.adk.apps.app import EventsCompactionConfig
from google.adk.apps.llm_event_summarizer import LlmEventSummarizer
from google.adk.models.google_llm import Gemini
from google.adk.plugins.context_filter_plugin import ContextFilterPlugin
from google.genai import types

from acme_incident_agent.config import AgentSettings, ModelRouter, TaskComplexity

COMPACTION_PROMPT_TEMPLATE = """\
Summarize the earlier Acme Shop incident triage turns into a concise, factual state snapshot.
Preserve:
- Canonical service name, active/stable versions, and severity
- Concrete metric values, error codes, runbook IDs, and past incident IDs
- Human approval decisions and created ticket IDs
Drop verbose raw log repetitions. Never re-introduce redacted PII.
"""


@dataclass(frozen=True)
class CompactionReport:
    """Deterministic summary produced when compacting a message list to fit a token budget."""

    original_messages: int
    retained_messages: int
    compacted_messages: int
    estimated_tokens_before: int
    estimated_tokens_after: int
    summary_text: str


def estimate_content_tokens(content: types.Content) -> int:
    """Approximate token count (~4 characters per token) for a single ``types.Content`` item."""
    chars = 0
    for part in content.parts or []:
        if part.text:
            chars += len(part.text)
        elif part.function_call:
            chars += len(str(part.function_call.args or "")) + len(part.function_call.name or "")
        elif part.function_response:
            chars += len(str(part.function_response.response or "")) + len(
                part.function_response.name or ""
            )
    return max(1, chars // 4)


def _extract_snippet(content: types.Content, max_chars: int = 120) -> str:
    texts = [part.text.strip() for part in (content.parts or []) if part.text]
    joined = " ".join(texts).replace("\n", " ").strip()
    if not joined:
        return f"[{content.role or 'turn'} tool/event]"
    if len(joined) <= max_chars:
        return joined
    return joined[: max_chars - 3].rstrip() + "..."


def compact_contents_to_token_budget(
    contents: list[types.Content],
    *,
    max_tokens: int,
    keep_recent: int = 4,
) -> tuple[list[types.Content], CompactionReport]:
    """Compact older conversation contents into a deterministic sliding-window summary.

    Always retains the first message (anchor incident description) and up to
    ``keep_recent`` trailing messages, folding dropped middle turns into a single
    compact summary message so total estimated tokens stay bounded.
    """
    tokens_before = sum(estimate_content_tokens(c) for c in contents)
    if len(contents) <= keep_recent + 1 and tokens_before <= max_tokens:
        return list(contents), CompactionReport(
            original_messages=len(contents),
            retained_messages=len(contents),
            compacted_messages=0,
            estimated_tokens_before=tokens_before,
            estimated_tokens_after=tokens_before,
            summary_text="",
        )

    anchor = contents[0]
    tail_count = min(keep_recent, max(1, len(contents) - 1))
    tail = contents[-tail_count:]
    dropped = contents[1 : len(contents) - tail_count]

    # Trim additional leading messages from tail if still above max_tokens.
    while len(tail) > 1 and (
        estimate_content_tokens(anchor) + sum(estimate_content_tokens(c) for c in tail)
        > max_tokens
    ):
        dropped.append(tail.pop(0))

    if not dropped:
        tokens_after = sum(estimate_content_tokens(c) for c in [anchor, *tail])
        return [anchor, *tail], CompactionReport(
            original_messages=len(contents),
            retained_messages=1 + len(tail),
            compacted_messages=0,
            estimated_tokens_before=tokens_before,
            estimated_tokens_after=tokens_after,
            summary_text="",
        )

    bullet_lines = [
        f"- ({item.role or 'unknown'}) {_extract_snippet(item)}" for item in dropped
    ]
    summary_text = (
        f"[Compacted {len(dropped)} earlier turns to stay within {max_tokens}-token budget]\n"
        + "\n".join(bullet_lines[:8])
    )
    if len(bullet_lines) > 8:
        summary_text += f"\n- ... ({len(bullet_lines) - 8} additional earlier turns omitted)"

    summary_content = types.Content(
        role="user",
        parts=[types.Part(text=summary_text)],
    )
    compacted = [anchor, summary_content, *tail]
    tokens_after = sum(estimate_content_tokens(c) for c in compacted)
    return compacted, CompactionReport(
        original_messages=len(contents),
        retained_messages=len(compacted),
        compacted_messages=len(dropped),
        estimated_tokens_before=tokens_before,
        estimated_tokens_after=tokens_after,
        summary_text=summary_text,
    )


def build_token_budget_filter(
    *,
    max_tokens: int = 12000,
    keep_recent: int = 4,
) -> Callable[[list[types.Content]], list[types.Content]]:
    """Return a ``custom_filter`` callable compatible with ADK ``ContextFilterPlugin``."""

    def _filter(contents: list[types.Content]) -> list[types.Content]:
        compacted, _ = compact_contents_to_token_budget(
            contents,
            max_tokens=max_tokens,
            keep_recent=keep_recent,
        )
        return compacted

    return _filter


def build_events_compaction_config(
    settings: AgentSettings,
    *,
    attach_llm_summarizer: bool = True,
) -> EventsCompactionConfig:
    """Create ADK ``EventsCompactionConfig`` routed to the low-cost Flash model tier."""
    router = ModelRouter(settings)
    decision = router.route(TaskComplexity.COMPACTION)
    summarizer = (
        LlmEventSummarizer(
            llm=Gemini(model=decision.model_name),
            prompt_template=COMPACTION_PROMPT_TEMPLATE,
        )
        if attach_llm_summarizer
        else None
    )
    return EventsCompactionConfig(
        summarizer=summarizer,
        compaction_interval=settings.compaction_interval,
        overlap_size=settings.compaction_overlap_size,
        token_threshold=settings.context_max_tokens,
        event_retention_size=settings.context_window_max_invocations,
    )


def build_context_filter_plugin(settings: AgentSettings) -> ContextFilterPlugin:
    """Create ADK ``ContextFilterPlugin`` combining invocation windowing and token budgeting."""
    return ContextFilterPlugin(
        num_invocations_to_keep=settings.context_window_max_invocations,
        custom_filter=build_token_budget_filter(
            max_tokens=settings.context_max_tokens,
            keep_recent=max(2, settings.context_window_max_invocations - 1),
        ),
        name="acme_context_compaction_filter",
    )


def build_context_cache_config(settings: AgentSettings) -> ContextCacheConfig | None:
    """Enable Vertex AI / Gemini prompt context caching when configured."""
    if not settings.enable_context_cache:
        return None
    return ContextCacheConfig(
        cache_intervals=10,
        ttl_seconds=1800,
        min_tokens=2048,
    )
