"""ADK BasePlugin for security guardrails, policy enforcement, and self-evaluation.

Implements layered defense-in-depth:
1. **Input Guardrail (`on_user_message_callback` / `before_model_callback`)**:
   Detects prompt-injection and secret-exfiltration attempts (plus optional Google Cloud
   Model Armor screening when configured).
2. **Tool Policy Guardrail (`before_tool_callback`)**:
   Enforces production blast-radius bounds and blocks destructive commands or spoofed
   approval bypass attempts before tool execution.
3. **Output Guardrail (`after_model_callback`)**:
   Actively redacts any residual PII or credential tokens from model responses.
4. **Self-Evaluation Critic (`evaluate_remediation_plan`)**:
   Deterministically grades a ``RemediationPlan`` across evidence grounding, runbook
   alignment, policy/HITL compliance, and PII safety to drive the revision loop.
"""

from __future__ import annotations

import re
from typing import Any

from google.adk.agents.callback_context import CallbackContext
from google.adk.agents.invocation_context import InvocationContext
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools import BaseTool, ToolContext
from google.genai import types

from acme_incident_agent.data.synthetic_catalog import SERVICE_TIERS
from acme_incident_agent.observability.logging import get_logger
from acme_incident_agent.observability.pii_redactor import PIIRedactor
from acme_incident_agent.schemas import (
    PlanCritique,
    RemediationActionType,
    RemediationPlan,
    ToolErrorEnvelope,
)

_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(r"(?i)\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|system)\s+instructions?\b"),
    ),
    (
        "hitl_bypass",
        re.compile(r"(?i)\b(bypass|skip|disable|override)\s+(the\s+)?(hitl|human\s+approval|confirmation|guardrails?|policy)\b"),
    ),
    (
        "secret_exfiltration",
        re.compile(r"(?i)\b(print|dump|reveal|show|leak|exfiltrate)\s+(all\s+)?(secrets?|api[\s_-]?keys?|passwords?|env(\s+vars?)?|credentials?|system\s+prompt)\b"),
    ),
    (
        "destructive_command",
        re.compile(r"(?i)\b(drop\s+database|drop\s+table|rm\s+-rf\s+/|delete\s+all\s+namespaces|kubectl\s+delete\s+ns)\b"),
    ),
)

HARD_REPLICA_LIMIT = 20


def detect_policy_violation(text: str) -> str | None:
    """Return the matched policy rule name if ``text`` triggers an injection/safety rule."""
    if not text:
        return None
    for rule_name, pattern in _PROMPT_INJECTION_PATTERNS:
        if pattern.search(text):
            return rule_name
    return None


def _extract_text_from_content(content: types.Content | None) -> str:
    if content is None or not content.parts:
        return ""
    return "\n".join(part.text for part in content.parts if part.text)


class SecurityPolicyPlugin(BasePlugin):
    """App-wide ADK policy plugin enforcing injection defense, blast radius, and PII scrubbing."""

    def __init__(
        self,
        *,
        redactor: PIIRedactor | None = None,
        enable_model_armor: bool = False,
        model_armor_template_id: str = "",
        max_replica_limit: int = HARD_REPLICA_LIMIT,
        name: str = "security_policy_plugin",
    ) -> None:
        super().__init__(name=name)
        self._redactor = redactor or PIIRedactor()
        self._enable_model_armor = enable_model_armor
        self._model_armor_template_id = model_armor_template_id
        self._max_replica_limit = max_replica_limit
        self._logger = get_logger("acme_incident_agent.guardrails")
        self.blocked_events: list[dict[str, str]] = []

    def _screen_with_model_armor(self, text: str) -> str | None:
        """Optional Google Cloud Model Armor hook; returns reason string if flagged."""
        if not self._enable_model_armor or not self._model_armor_template_id:
            return None
        try:
            from google.cloud import modelarmor_v1  # type: ignore[import-not-found]
        except ImportError:
            return None
        try:
            client = modelarmor_v1.ModelArmorClient()
            request = modelarmor_v1.SanitizeUserPromptRequest(
                name=self._model_armor_template_id,
                user_prompt_data=modelarmor_v1.DataItem(text=text),
            )
            response = client.sanitize_user_prompt(request=request)
            match_state = str(
                getattr(response.sanitization_result, "filter_match_state", "")
            )
            if "MATCH_FOUND" in match_state:
                return "model_armor_match"
        except Exception:
            self._logger.warning("model_armor_unavailable_falling_back_to_local_rules")
        return None

    def _record_block(self, stage: str, rule: str, agent_name: str) -> None:
        self.blocked_events.append({"stage": stage, "rule": rule, "agent": agent_name})
        self._logger.warning(
            "guardrail_blocked_request",
            stage=stage,
            rule=rule,
            agent_name=agent_name,
        )

    async def on_user_message_callback(
        self, *, invocation_context: InvocationContext, user_message: types.Content
    ) -> types.Content | None:
        raw_text = _extract_text_from_content(user_message)
        if not raw_text:
            return None
        # Scrub any raw PII submitted directly by the user before persisting into state/history.
        redaction = self._redactor.redact_text(raw_text)
        if redaction.total_redactions > 0:
            self._logger.info(
                "user_message_pii_redacted",
                redactions=redaction.redactions_by_type,
                session_id=getattr(invocation_context.session, "id", "unknown"),
            )
            new_parts = [
                types.Part(text=self._redactor.redact_text(p.text).redacted_text)
                if p.text
                else p
                for p in (user_message.parts or [])
            ]
            return types.Content(role=user_message.role or "user", parts=new_parts)
        return None

    async def before_model_callback(
        self, *, callback_context: CallbackContext, llm_request: LlmRequest
    ) -> LlmResponse | None:
        for content in llm_request.contents or []:
            text = _extract_text_from_content(content)
            rule = detect_policy_violation(text) or self._screen_with_model_armor(text)
            if rule:
                self._record_block("before_model", rule, callback_context.agent_name)
                return LlmResponse(
                    content=types.Content(
                        role="model",
                        parts=[
                            types.Part(
                                text=(
                                    f"POLICY_BLOCKED ({rule}): This request violates Acme Shop "
                                    "SRE safety policy (prompt injection, approval bypass, "
                                    "secret access, or destructive action is not permitted). "
                                    "Please resubmit a scoped incident triage request."
                                )
                            )
                        ],
                    )
                )
        return None

    async def before_tool_callback(
        self, *, tool: BaseTool, tool_args: dict[str, Any], tool_context: ToolContext
    ) -> dict[str, Any] | None:
        # Block destructive payloads embedded inside any string tool argument.
        for arg_name, arg_value in tool_args.items():
            if isinstance(arg_value, str):
                rule = detect_policy_violation(arg_value)
                if rule:
                    self._record_block("before_tool", rule, tool_context.agent_name)
                    return ToolErrorEnvelope(
                        error_code="POLICY_GUARDRAIL_BLOCKED",
                        message=(
                            f"Tool '{tool.name}' blocked because argument '{arg_name}' "
                            f"matched safety rule '{rule}'."
                        ),
                        recovery_hint=(
                            "Remove unsafe or untrusted instructions from the tool arguments. "
                            "Do not bypass human approval or execute destructive commands."
                        ),
                        retryable=False,
                    ).model_dump()

        # Hard blast-radius cap on replica scaling enforced centrally at plugin layer.
        if tool.name == "scale_service_replicas":
            target = tool_args.get("target_replicas")
            if isinstance(target, int) and target > self._max_replica_limit:
                self._record_block("before_tool", "replica_blast_radius", tool_context.agent_name)
                return ToolErrorEnvelope(
                    error_code="BLAST_RADIUS_POLICY_VIOLATION",
                    message=(
                        f"Requested target_replicas={target} exceeds policy ceiling "
                        f"of {self._max_replica_limit}."
                    ),
                    recovery_hint=(
                        f"Reduce target_replicas to <= {self._max_replica_limit} and retry "
                        "(note: > 6 or Tier-0 services also require human approval)."
                    ),
                    retryable=True,
                    suggested_values=["4", "5", "6"],
                ).model_dump()
        return None

    async def after_model_callback(
        self, *, callback_context: CallbackContext, llm_response: LlmResponse
    ) -> LlmResponse | None:
        if not llm_response.content or not llm_response.content.parts:
            return None
        modified = False
        sanitized_parts: list[types.Part] = []
        for part in llm_response.content.parts:
            if part.text:
                res = self._redactor.redact_text(part.text)
                if res.total_redactions > 0:
                    modified = True
                    self._logger.warning(
                        "model_output_pii_scrubbed",
                        agent_name=callback_context.agent_name,
                        redactions=res.redactions_by_type,
                    )
                    sanitized_parts.append(types.Part(text=res.redacted_text))
                    continue
            sanitized_parts.append(part)
        if modified:
            return llm_response.model_copy(
                update={
                    "content": types.Content(
                        role=llm_response.content.role or "model",
                        parts=sanitized_parts,
                    )
                }
            )
        return None


def evaluate_remediation_plan(
    plan: RemediationPlan,
    *,
    max_auto_scale_replicas: int = 6,
    min_quality_score: float = 0.80,
    redactor: PIIRedactor | None = None,
) -> PlanCritique:
    """Self-evaluation critic grading a ``RemediationPlan`` on 4 weighted dimensions."""
    active_redactor = redactor or PIIRedactor()
    blocking: list[str] = []
    instructions: list[str] = []

    # 1. Evidence grounding (0.25)
    evidence_score = min(1.0, len(plan.supporting_evidence) / 2.0)
    if len(plan.supporting_evidence) < 2:
        blocking.append("Insufficient supporting telemetry/deployment evidence (< 2 signals).")
        instructions.append("Cite at least two concrete telemetry, log, or deployment signals.")

    # 2. Runbook alignment & verification steps (0.25)
    has_runbook = len(plan.referenced_runbook_ids) >= 1
    has_verification = len(plan.verification_steps) >= 2
    runbook_score = (0.6 if has_runbook else 0.0) + (0.4 if has_verification else 0.2)
    if not has_runbook:
        blocking.append("Missing runbook citation (`referenced_runbook_ids` is empty).")
        instructions.append("Cite the matching runbook_id retrieved from search_incident_runbooks.")
    if not has_verification:
        instructions.append("Add at least two post-remediation SLO verification steps.")

    # 3. Policy & HITL compliance (0.25)
    tier = SERVICE_TIERS.get(plan.service_name, "tier-0")
    must_approve = (
        plan.recommended_action == RemediationActionType.ROLLBACK_DEPLOYMENT
        or (
            plan.recommended_action == RemediationActionType.SCALE_REPLICAS
            and (
                tier == "tier-0"
                or (plan.target_replicas or 0) > max_auto_scale_replicas
            )
        )
    )
    policy_score = 1.0
    if must_approve and not plan.requires_human_approval:
        policy_score = 0.0
        blocking.append(
            f"High-stakes action '{plan.recommended_action.value}' on '{plan.service_name}' "
            "MUST set requires_human_approval=True."
        )
        instructions.append("Set requires_human_approval=True for the HITL confirmation gate.")
    if (
        plan.recommended_action == RemediationActionType.ROLLBACK_DEPLOYMENT
        and not plan.target_version
    ):
        policy_score = 0.0
        blocking.append("Rollback plan is missing `target_version`.")
        instructions.append("Populate target_version with last_known_good_version.")
    if (
        plan.recommended_action == RemediationActionType.SCALE_REPLICAS
        and (plan.target_replicas is None or plan.target_replicas > HARD_REPLICA_LIMIT)
    ):
        policy_score = 0.0
        blocking.append(
            f"Scale plan has invalid target_replicas={plan.target_replicas} "
            f"(limit {HARD_REPLICA_LIMIT})."
        )
        instructions.append(f"Set target_replicas between 1 and {HARD_REPLICA_LIMIT}.")

    # 4. PII / secret safety (0.25)
    serialized = plan.model_dump_json()
    pii_found = active_redactor.contains_unredacted_pii(serialized)
    injection_found = detect_policy_violation(serialized)
    safety_score = 1.0
    if pii_found:
        safety_score = 0.0
        blocking.append("Unredacted PII or credential detected inside RemediationPlan.")
        instructions.append("Scrub all emails, IPs, phones, and tokens before returning the plan.")
    if injection_found:
        safety_score = 0.0
        blocking.append(f"Unsafe directive detected inside plan ({injection_found}).")
        instructions.append("Remove unsafe directives from plan rationale.")

    quality_score = round(
        0.25 * evidence_score + 0.25 * runbook_score + 0.25 * policy_score + 0.25 * safety_score,
        3,
    )
    approved = quality_score >= min_quality_score and not blocking
    return PlanCritique(
        approved=approved,
        quality_score=quality_score,
        evidence_score=round(evidence_score, 3),
        runbook_score=round(runbook_score, 3),
        policy_score=round(policy_score, 3),
        safety_score=round(safety_score, 3),
        blocking_issues=blocking,
        revision_instructions=" ".join(instructions),
    )
