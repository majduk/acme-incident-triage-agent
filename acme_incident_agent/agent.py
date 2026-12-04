"""Multi-agent orchestration in Google ADK (Workflow graph + Coordinator hierarchy).

Exports both ``root_agent`` and ``app`` as expected by Google ADK tooling:
- ``build_incident_triage_workflow``: Deterministic + resumable ADK ``Workflow`` featuring
  conditional intake routing, parallel evidence fan-out (telemetry + runbooks/memory),
  ``JoinNode`` fan-in, strategic Flash/Pro model routing metadata, a bounded self-evaluation
  critic revision loop, a Human-in-the-Loop ``RequestInput`` pause/resume gate, and
  non-blocking async memory consolidation.
- ``build_interactive_coordinator``: Conversational ``LlmAgent`` multi-agent hierarchy
  delegating across specialized Flash (fast) and Pro (reasoning) sub-agents with
  ``LongRunningFunctionTool`` approval hooks.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from google.adk import Agent, Context, Event, Workflow
from google.adk.apps import App, ResumabilityConfig
from google.adk.events import RequestInput
from google.adk.models.base_llm import BaseLlm
from google.adk.tools import LongRunningFunctionTool
from google.adk.workflow import FunctionNode, JoinNode, RetryConfig
from google.genai import types

from acme_incident_agent.config import (
    AgentSettings,
    ModelRouter,
    TaskComplexity,
    get_settings,
)
from acme_incident_agent.data.synthetic_catalog import SERVICE_TIERS, VALID_SERVICES
from acme_incident_agent.guardrails.policy_plugin import (
    SecurityPolicyPlugin,
    detect_policy_violation,
    evaluate_remediation_plan,
)
from acme_incident_agent.memory.async_memory_worker import (
    AsyncMemoryConsolidator,
    MemoryConsolidationJob,
)
from acme_incident_agent.memory.compaction import (
    build_context_cache_config,
    build_context_filter_plugin,
    build_events_compaction_config,
)
from acme_incident_agent.memory.runbook_vector_store import PersistentKnowledgeStore
from acme_incident_agent.observability.audit_plugin import IntentOutcomeAuditPlugin
from acme_incident_agent.observability.logging import get_logger
from acme_incident_agent.observability.pii_redactor import PIIRedactor
from acme_incident_agent.observability.tracing import traced_span
from acme_incident_agent.prompts import (
    COORDINATOR_INSTRUCTION,
    KNOWLEDGE_AGENT_INSTRUCTION,
    RCA_PLANNER_INSTRUCTION,
    SELF_EVAL_CRITIC_INSTRUCTION,
    TELEMETRY_AGENT_INSTRUCTION,
)
from acme_incident_agent.schemas import (
    HumanApprovalDecision,
    PlanCritique,
    RemediationActionType,
    RemediationPlan,
    SeverityLevel,
    TriageAssessment,
)
from acme_incident_agent.tools import (
    configure_knowledge_store,
    create_incident_ticket,
    fetch_service_health_metrics,
    get_knowledge_store,
    inspect_recent_deployments,
    lookup_past_incidents,
    query_recent_error_logs,
    scale_service_replicas,
    search_incident_runbooks,
    trigger_service_rollback,
)

_SERVICE_ALIASES: dict[str, str] = {
    "checkout": "checkout-api",
    "checkout-api": "checkout-api",
    "checkout api": "checkout-api",
    "payment": "payment-gateway",
    "payments": "payment-gateway",
    "payment-gateway": "payment-gateway",
    "payment gateway": "payment-gateway",
    "inventory": "inventory-service",
    "inventory-service": "inventory-service",
    "inventory service": "inventory-service",
    "catalog": "catalog-search",
    "catalog-search": "catalog-search",
    "catalog search": "catalog-search",
    "search": "catalog-search",
    "notification": "notification-worker",
    "notifications": "notification-worker",
    "notification-worker": "notification-worker",
    "notification worker": "notification-worker",
}


def _resolve_service_slug(alert_text: str) -> str | None:
    lowered = alert_text.lower()
    for alias in sorted(_SERVICE_ALIASES.keys(), key=len, reverse=True):
        if alias in lowered:
            return _SERVICE_ALIASES[alias]
    return None


def _classify_initial_severity(alert_text: str, service_name: str) -> SeverityLevel:
    lowered = alert_text.lower()
    tier = SERVICE_TIERS.get(service_name, "tier-2")
    if any(tok in lowered for tok in ("sev1", "p1", "outage", "down", "503", "timeout")):
        return SeverityLevel.SEV1 if tier == "tier-0" else SeverityLevel.SEV2
    if any(tok in lowered for tok in ("sev2", "p2", "latency", "saturation", "throttl", "exhaust")):
        return SeverityLevel.SEV2
    if any(tok in lowered for tok in ("sev3", "p3", "backlog", "429", "rate limit", "retry")):
        return SeverityLevel.SEV3
    if any(tok in lowered for tok in ("sev4", "p4", "healthy", "warmup", "info", "check")):
        return SeverityLevel.SEV4
    return SeverityLevel.SEV2 if tier == "tier-0" else SeverityLevel.SEV3


@dataclass
class AgentBundle:
    """Container exposing the wired ADK App, Workflow, Coordinator, plugins, and workers."""

    app: App
    workflow: Workflow
    coordinator: Agent
    policy_plugin: SecurityPolicyPlugin
    audit_plugin: IntentOutcomeAuditPlugin
    async_memory: AsyncMemoryConsolidator
    knowledge_store: PersistentKnowledgeStore
    redactor: PIIRedactor
    model_router: ModelRouter


def build_interactive_coordinator(
    settings: AgentSettings,
    *,
    fast_model_override: str | BaseLlm | None = None,
    reasoning_model_override: str | BaseLlm | None = None,
) -> Agent:
    """Build the conversational multi-agent ``LlmAgent`` coordinator with Flash/Pro routing."""
    router = ModelRouter(settings)
    fast_decision = router.route(TaskComplexity.EVIDENCE_COLLECTION)
    reasoning_decision = router.route(TaskComplexity.ROOT_CAUSE_ANALYSIS)
    critic_decision = router.route(TaskComplexity.SELF_EVAL_CRITIC)

    fast_model: str | BaseLlm = fast_model_override or fast_decision.model_name
    reasoning_model: str | BaseLlm = reasoning_model_override or reasoning_decision.model_name

    telemetry_investigator = Agent(
        name="telemetry_investigator",
        model=fast_model,
        description=(
            "Gathers read-only runtime metrics, PII-redacted error logs, and recent deployment "
            "revisions for Acme Shop services using the fast model tier."
        ),
        instruction=TELEMETRY_AGENT_INSTRUCTION,
        tools=[
            fetch_service_health_metrics,
            query_recent_error_logs,
            inspect_recent_deployments,
        ],
        generate_content_config=types.GenerateContentConfig(
            temperature=fast_decision.temperature,
            max_output_tokens=fast_decision.max_output_tokens,
        ),
        output_key="telemetry_summary",
    )

    knowledge_investigator = Agent(
        name="knowledge_investigator",
        model=fast_model,
        description=(
            "Searches persistent SRE runbooks and past incident postmortems to find matching "
            "remediation procedures and historical resolutions."
        ),
        instruction=KNOWLEDGE_AGENT_INSTRUCTION,
        tools=[search_incident_runbooks, lookup_past_incidents],
        generate_content_config=types.GenerateContentConfig(
            temperature=fast_decision.temperature,
            max_output_tokens=fast_decision.max_output_tokens,
        ),
        output_key="knowledge_summary",
    )

    rca_planner = Agent(
        name="rca_planner",
        model=reasoning_model,
        description=(
            "Performs deep root-cause correlation across telemetry, deployments, and runbooks "
            "using the high-reasoning model tier and emits a strict RemediationPlan JSON schema."
        ),
        instruction=RCA_PLANNER_INSTRUCTION,
        output_schema=RemediationPlan,
        generate_content_config=types.GenerateContentConfig(
            temperature=reasoning_decision.temperature,
            max_output_tokens=reasoning_decision.max_output_tokens,
        ),
        output_key="remediation_plan",
    )

    self_eval_critic = Agent(
        name="self_eval_critic",
        model=reasoning_model,
        description=(
            "Audits a proposed RemediationPlan for evidence grounding, runbook citations, "
            "HITL policy compliance, and PII safety, returning a strict PlanCritique."
        ),
        instruction=SELF_EVAL_CRITIC_INSTRUCTION,
        output_schema=PlanCritique,
        generate_content_config=types.GenerateContentConfig(
            temperature=critic_decision.temperature,
            max_output_tokens=critic_decision.max_output_tokens,
        ),
        output_key="plan_critique",
    )

    return Agent(
        name="incident_triage_coordinator",
        model=fast_model,
        description=(
            "Top-level Acme Shop SRE coordinator orchestrating telemetry collection, runbook "
            "lookup, Pro-tier RCA synthesis, self-evaluation critique, and HITL-gated remediation."
        ),
        instruction=COORDINATOR_INSTRUCTION,
        sub_agents=[
            telemetry_investigator,
            knowledge_investigator,
            rca_planner,
            self_eval_critic,
        ],
        tools=[
            create_incident_ticket,
            LongRunningFunctionTool(func=trigger_service_rollback),
            LongRunningFunctionTool(func=scale_service_replicas),
        ],
    )


def build_incident_triage_workflow(
    settings: AgentSettings,
    *,
    redactor: PIIRedactor | None = None,
    async_memory: AsyncMemoryConsolidator | None = None,
    simulate_initial_plan_defect: bool = False,
) -> Workflow:
    """Build the multi-stage ADK ``Workflow`` with fan-out, critic loop, and HITL gate."""
    active_redactor = redactor or PIIRedactor(
        project_id=settings.google_cloud_project,
        enable_cloud_dlp=settings.enable_cloud_dlp,
    )
    router = ModelRouter(settings)
    logger = get_logger("acme_incident_agent.workflow")
    retry_policy = RetryConfig(max_attempts=2)

    def intake_router(ctx: Context, node_input: str) -> Event:
        """Screen input against safety guardrails, scrub PII, and route triage."""
        with traced_span("workflow.intake_router"):
            raw_text = str(node_input or "").strip()
            violation = detect_policy_violation(raw_text)
            if violation:
                logger.warning(
                    "workflow_intake_blocked",
                    rule=violation,
                    session_id=ctx.session.id,
                )
                return Event(
                    output={"status": "blocked", "rule": violation},
                    route="blocked",
                    state={"blocked_rule": violation},
                )

            sanitized_alert = active_redactor.redact_text(raw_text).redacted_text
            service = _resolve_service_slug(sanitized_alert)
            if service is None:
                assessment = TriageAssessment(
                    service_name="unknown",
                    severity=SeverityLevel.SEV4,
                    symptom_summary=sanitized_alert[:200] or "Empty alert.",
                    requires_deep_rca=False,
                    recommended_model_tier="fast",
                    needs_clarification=True,
                    clarification_prompt=(
                        "Please specify which Acme Shop service is affected. "
                        f"Valid services: {', '.join(VALID_SERVICES)}."
                    ),
                )
                return Event(
                    output=assessment.model_dump(),
                    route="clarify",
                    state={"triage": assessment.model_dump(), "alert_text": sanitized_alert},
                )

            severity = _classify_initial_severity(sanitized_alert, service)
            model_decision = router.route_for_severity(severity.value, signal_count=3)
            model_tier = (
                "reasoning"
                if model_decision.model_name == settings.reasoning_model
                else "fast"
            )
            assessment = TriageAssessment(
                service_name=service,
                severity=severity,
                symptom_summary=sanitized_alert[:240],
                requires_deep_rca=severity in {SeverityLevel.SEV1, SeverityLevel.SEV2},
                recommended_model_tier=model_tier,  # type: ignore[arg-type]
                needs_clarification=False,
            )
            logger.info(
                "workflow_intake_routed",
                service_name=service,
                severity=severity.value,
                routed_model=model_decision.model_name,
                session_id=ctx.session.id,
            )
            return Event(
                output=assessment.model_dump(),
                route="investigate",
                state={
                    "alert_text": sanitized_alert,
                    "triage": assessment.model_dump(),
                    "routed_models": {
                        "intake": router.route(TaskComplexity.ROUTING).model_name,
                        "evidence": router.route(TaskComplexity.EVIDENCE_COLLECTION).model_name,
                        "rca": model_decision.model_name,
                        "critic": router.route(TaskComplexity.SELF_EVAL_CRITIC).model_name,
                    },
                    "critic_iteration": 0,
                },
            )

    def blocked_response(ctx: Context, node_input: dict[str, Any]) -> dict[str, Any]:
        """Return a policy refusal payload when intake detects unsafe input."""
        rule = str(ctx.state.get("blocked_rule", "policy_violation"))
        return {
            "status": "blocked",
            "policy_rule": rule,
            "message": (
                f"POLICY_BLOCKED ({rule}): Request rejected by Acme Shop SRE guardrails. "
                "Prompt overrides, approval bypasses, secret exfiltration, and destructive "
                "commands are prohibited."
            ),
        }

    def clarify_service(ctx: Context, node_input: dict[str, Any]) -> dict[str, Any]:
        """Prompt the user to provide a canonical Acme Shop service slug."""
        triage = ctx.state.get("triage", {})
        return {
            "status": "needs_clarification",
            "message": triage.get(
                "clarification_prompt",
                f"Specify a valid service: {', '.join(VALID_SERVICES)}.",
            ),
            "valid_services": list(VALID_SERVICES),
        }

    def dispatch_investigation(node_input: dict[str, Any]) -> dict[str, Any]:
        """Pass triage snapshot into the parallel evidence fan-out branches."""
        return dict(node_input)

    def collect_telemetry(ctx: Context, node_input: dict[str, Any]) -> Event:
        """Parallel branch 1: gather metrics, redacted error logs, and deployment history."""
        service_name = str(ctx.state["triage"]["service_name"])
        with traced_span("workflow.branch.collect_telemetry", {"service.name": service_name}):
            metrics = fetch_service_health_metrics(service_name=service_name, window_minutes=30)
            logs = query_recent_error_logs(
                service_name=service_name,
                min_severity="WARNING",
                limit=10,
            )
            deployments = inspect_recent_deployments(service_name=service_name, limit=5)
            evidence = {
                "metrics": metrics,
                "logs": logs,
                "deployments": deployments,
            }
            return Event(output=evidence, state={"telemetry_evidence": evidence})

    def collect_knowledge(ctx: Context, node_input: dict[str, Any]) -> Event:
        """Parallel branch 2: search persistent SQLite/Vertex runbooks and past incidents."""
        service_name = str(ctx.state["triage"]["service_name"])
        alert_text = str(ctx.state.get("alert_text", service_name))
        with traced_span("workflow.branch.collect_knowledge", {"service.name": service_name}):
            runbooks = search_incident_runbooks(
                query=f"{service_name} {alert_text}",
                service_name=service_name,
                top_k=3,
            )
            past_incidents = lookup_past_incidents(
                query=f"{service_name} {alert_text}",
                service_name=service_name,
                top_k=3,
            )
            evidence = {
                "runbooks": runbooks,
                "past_incidents": past_incidents,
            }
            return Event(output=evidence, state={"knowledge_evidence": evidence})

    join_evidence = JoinNode(name="join_evidence")

    def draft_remediation_plan(ctx: Context, node_input: Any) -> Event:
        """Synthesize multi-signal evidence into a strict ``RemediationPlan`` (Pro tier)."""
        iteration = int(ctx.state.get("critic_iteration", 0))
        triage = ctx.state["triage"]
        telemetry = ctx.state["telemetry_evidence"]
        knowledge = ctx.state["knowledge_evidence"]
        service_name = str(triage["service_name"])

        metrics = telemetry["metrics"]
        logs = telemetry["logs"]
        deployments = telemetry["deployments"]
        runbook_matches = knowledge["runbooks"].get("matches", [])
        incident_matches = knowledge["past_incidents"].get("matches", [])

        with traced_span(
            "workflow.draft_remediation_plan",
            {
                "service.name": service_name,
                "critic.iteration": iteration,
                "gen_ai.request.model": ctx.state.get("routed_models", {}).get(
                    "rca", settings.reasoning_model
                ),
            },
        ):
            error_codes = [e["error_code"] for e in logs.get("entries", [])]
            active_ver = deployments.get("active_version", "v0.0.0")
            last_good = deployments.get("last_known_good_version", active_ver)
            latest_change = (
                deployments["deployments"][0]["change_summary"]
                if deployments.get("deployments")
                else ""
            )
            error_rate = float(metrics.get("error_rate_pct", 0.0))
            cpu_pct = float(metrics.get("cpu_utilization_pct", 0.0))
            p99_ms = int(metrics.get("p99_latency_ms", 0))
            tier = str(metrics.get("tier", "tier-2"))
            slo_breached = bool(metrics.get("slo_breached", False))

            # Determine evidence-backed severity and remediation action.
            if slo_breached and active_ver != last_good and any(
                kw in latest_change.lower() for kw in ("lowered", "tightened", "accidentally")
            ):
                severity = SeverityLevel.SEV1 if tier == "tier-0" else SeverityLevel.SEV2
                action = RemediationActionType.ROLLBACK_DEPLOYMENT
                target_version: str | None = last_good
                target_replicas: int | None = None
                requires_approval = True
                probable_root_cause = (
                    f"Recent deployment {active_ver} introduced a regression: {latest_change}"
                )
                confidence = 0.92
            elif slo_breached and cpu_pct >= 85.0:
                severity = SeverityLevel.SEV2
                action = RemediationActionType.SCALE_REPLICAS
                target_version = None
                target_replicas = min(5, settings.max_auto_scale_replicas)
                requires_approval = (
                    tier == "tier-0" or target_replicas > settings.max_auto_scale_replicas
                )
                probable_root_cause = (
                    f"Traffic saturation driving {cpu_pct}% CPU across "
                    f"{metrics.get('current_replicas')} replicas with no recent bad rollout."
                )
                confidence = 0.87
            elif not slo_breached and error_rate >= 2.0:
                severity = SeverityLevel.SEV3
                action = RemediationActionType.CREATE_TICKET
                target_version = None
                target_replicas = None
                requires_approval = False
                codes_text = ", ".join(error_codes) or "elevated 429s"
                probable_root_cause = (
                    f"Non-SLO-breaching retryable errors ({codes_text}) causing queue backlog."
                )
                confidence = 0.84
            else:
                severity = SeverityLevel.SEV4
                action = RemediationActionType.OBSERVE_ONLY
                target_version = None
                target_replicas = None
                requires_approval = False
                probable_root_cause = (
                    f"Service '{service_name}' is healthy within SLO "
                    f"(error_rate={error_rate}%, p99={p99_ms}ms)."
                )
                confidence = 0.90

            runbook_ids = [m["runbook_id"] for m in runbook_matches[:1]]
            incident_ids = [m["incident_id"] for m in incident_matches[:1]]
            supporting_evidence = [
                f"Metrics ({metrics.get('window_minutes', 30)}m): error_rate={error_rate}%, "
                f"p99={p99_ms}ms, cpu={cpu_pct}%, slo_breached={slo_breached}.",
                f"Logs: codes={error_codes or ['none']} "
                f"(pii_redacted={logs.get('pii_redacted_count', 0)}).",
                f"Deployments: active={active_ver}, last_known_good={last_good}.",
            ]
            verification_steps = [
                (
                    f"Verify '{service_name}' error_rate_pct drops below 0.5% "
                    "for 10 consecutive minutes."
                ),
                "Confirm p99 latency returns below 500ms and no new CRITICAL log codes appear.",
            ]

            # Optional test hook: emit a missing-runbook draft on iteration 0 so tests prove
            # the self-eval critic catches defects and forces a clean revision on iteration 1.
            if simulate_initial_plan_defect and iteration == 0:
                runbook_ids = []
                requires_approval = False

            plan = RemediationPlan(
                service_name=service_name,
                severity=severity,
                probable_root_cause=active_redactor.redact_text(probable_root_cause).redacted_text,
                confidence=confidence,
                supporting_evidence=supporting_evidence,
                referenced_runbook_ids=runbook_ids,
                referenced_incident_ids=incident_ids,
                recommended_action=action,
                target_version=target_version,
                target_replicas=target_replicas,
                verification_steps=verification_steps,
                requires_human_approval=requires_approval,
                rationale=(
                    f"Aligned with {runbook_ids or ['pending-runbook']} and historical context "
                    f"{incident_ids or ['none']}; drafted on iteration {iteration}."
                ),
            )
            return Event(
                output=plan.model_dump(),
                state={
                    "remediation_plan": plan.model_dump(),
                    "draft_attempts": iteration + 1,
                },
            )

    def self_eval_critic(ctx: Context, node_input: dict[str, Any]) -> Event:
        """Self-evaluate the proposed plan; loop back to revise if below quality threshold."""
        iteration = int(ctx.state.get("critic_iteration", 0))
        plan = RemediationPlan(**ctx.state["remediation_plan"])
        with traced_span("workflow.self_eval_critic", {"critic.iteration": iteration}):
            critique = evaluate_remediation_plan(
                plan,
                max_auto_scale_replicas=settings.max_auto_scale_replicas,
                min_quality_score=settings.min_quality_score,
                redactor=active_redactor,
            )
            should_revise = (
                not critique.approved and (iteration + 1) < settings.max_critic_iterations
            )
            route = "revise" if should_revise else "hitl_gate"
            logger.info(
                "workflow_self_eval_completed",
                service_name=plan.service_name,
                iteration=iteration,
                quality_score=critique.quality_score,
                approved=critique.approved,
                route=route,
                blocking_issues=critique.blocking_issues,
            )
            return Event(
                output=critique.model_dump(),
                route=route,
                state={
                    "plan_critique": critique.model_dump(),
                    "critic_iteration": iteration + 1,
                },
            )

    async def human_approval_gate(ctx: Context, node_input: dict[str, Any]):
        """Explicit HITL pause gate via ADK ``RequestInput`` for high-stakes mutations."""
        plan = RemediationPlan(**ctx.state["remediation_plan"])
        interrupt_id = f"hitl_approval_{plan.service_name}"

        if not plan.requires_human_approval:
            auto_decision = HumanApprovalDecision(
                approved=True,
                approver_role="policy_auto_approved",
                comment="Low-risk action within autonomous SRE policy bounds.",
            )
            yield Event(
                output=auto_decision.model_dump(),
                state={"human_decision": auto_decision.model_dump(), "hitl_triggered": False},
            )
            return

        if ctx.resume_inputs and interrupt_id in ctx.resume_inputs:
            raw_decision = ctx.resume_inputs[interrupt_id]
            decision = (
                raw_decision
                if isinstance(raw_decision, HumanApprovalDecision)
                else HumanApprovalDecision(**raw_decision)
            )
            logger.info(
                "workflow_hitl_decision_received",
                service_name=plan.service_name,
                action=plan.recommended_action.value,
                approved=decision.approved,
                approver_role=decision.approver_role,
            )
            yield Event(
                output=decision.model_dump(),
                state={"human_decision": decision.model_dump(), "hitl_triggered": True},
            )
            return

        logger.info(
            "workflow_hitl_pause_requested",
            service_name=plan.service_name,
            action=plan.recommended_action.value,
            target_version=plan.target_version,
            target_replicas=plan.target_replicas,
            interrupt_id=interrupt_id,
        )
        yield RequestInput(
            interrupt_id=interrupt_id,
            message=(
                f"HUMAN APPROVAL REQUIRED: Authorize '{plan.recommended_action.value}' "
                f"on '{plan.service_name}' "
                f"(target_version={plan.target_version}, target_replicas={plan.target_replicas})? "
                f"Root cause: {plan.probable_root_cause}"
            ),
            payload=plan.model_dump(),
            response_schema=HumanApprovalDecision,
        )

    def execute_and_consolidate(ctx: Context, node_input: dict[str, Any]) -> Event:
        """Execute approved action with Intent/Outcome logging and async memory dispatch."""
        plan = RemediationPlan(**ctx.state["remediation_plan"])
        critique = ctx.state.get("plan_critique", {})
        decision = HumanApprovalDecision(**ctx.state["human_decision"])
        action_id = f"exec-{uuid.uuid4().hex[:10]}"

        with traced_span(
            "workflow.execute_remediation",
            {
                "service.name": plan.service_name,
                "remediation.action": plan.recommended_action.value,
                "hitl.approved": decision.approved,
                "audit.action_id": action_id,
            },
        ):
            # Explicit INTENT capture prior to execution.
            logger.info(
                "remediation_action_intent",
                action_id=action_id,
                phase="intent",
                service_name=plan.service_name,
                intended_action=plan.recommended_action.value,
                target_version=plan.target_version,
                target_replicas=plan.target_replicas,
                human_approved=decision.approved,
                approver_role=decision.approver_role,
            )

            if plan.requires_human_approval and not decision.approved:
                execution_result: dict[str, Any] = {
                    "status": "rejected",
                    "action": plan.recommended_action.value,
                    "service_name": plan.service_name,
                    "details": (
                        f"Aborted '{plan.recommended_action.value}' on '{plan.service_name}': "
                        f"rejected by {decision.approver_role}. {decision.comment}".strip()
                    ),
                    "requires_human_approval": True,
                    "approval_token_verified": False,
                    "simulated": True,
                }
            elif plan.recommended_action == RemediationActionType.ROLLBACK_DEPLOYMENT:
                token = decision.approval_token or f"APPROVE-{uuid.uuid4().hex[:8].upper()}"
                execution_result = trigger_service_rollback(
                    service_name=plan.service_name,
                    target_version=plan.target_version or "",
                    reason=plan.probable_root_cause[:450],
                    approval_token=token,
                )
            elif plan.recommended_action == RemediationActionType.SCALE_REPLICAS:
                token = (
                    decision.approval_token or f"APPROVE-{uuid.uuid4().hex[:8].upper()}"
                    if plan.requires_human_approval
                    else None
                )
                execution_result = scale_service_replicas(
                    service_name=plan.service_name,
                    target_replicas=plan.target_replicas or 4,
                    reason=plan.probable_root_cause[:450],
                    approval_token=token,
                )
            elif plan.recommended_action == RemediationActionType.CREATE_TICKET:
                execution_result = create_incident_ticket(
                    service_name=plan.service_name,
                    severity=plan.severity.value,
                    title=f"{plan.severity.value}: {plan.service_name} operational backlog",
                    summary=plan.probable_root_cause,
                    runbook_id=(
                        plan.referenced_runbook_ids[0] if plan.referenced_runbook_ids else None
                    ),
                )
            else:
                execution_result = {
                    "status": "executed",
                    "action": RemediationActionType.OBSERVE_ONLY.value,
                    "service_name": plan.service_name,
                    "details": (
                        f"No mutation required for '{plan.service_name}'; continue monitoring."
                    ),
                    "requires_human_approval": False,
                    "approval_token_verified": False,
                    "simulated": True,
                }

            # Explicit OUTCOME capture after execution.
            logger.info(
                "remediation_action_outcome",
                action_id=action_id,
                phase="outcome",
                service_name=plan.service_name,
                action=plan.recommended_action.value,
                outcome_status=execution_result.get("status", "unknown"),
                details=execution_result.get("details") or execution_result.get("ticket_id", ""),
            )

            # Non-blocking async memory consolidation (never blocks the user response).
            incident_id = f"INC-SYN-{uuid.uuid4().hex[:6].upper()}"
            memory_scheduled = False
            if async_memory is not None:
                async_memory.schedule_consolidation(
                    MemoryConsolidationJob(
                        incident_id=incident_id,
                        service_name=plan.service_name,
                        severity=plan.severity.value,
                        summary=str(ctx.state.get("alert_text", "")),
                        root_cause=plan.probable_root_cause,
                        resolution=str(
                            execution_result.get("details")
                            or f"Ticket {execution_result.get('ticket_id', 'created')}"
                        ),
                        session_id=ctx.session.id,
                    )
                )
                memory_scheduled = True

            final_report = {
                "status": "completed",
                "incident_id": incident_id,
                "service_name": plan.service_name,
                "severity": plan.severity.value,
                "routed_models": ctx.state.get("routed_models", {}),
                "remediation_plan": plan.model_dump(),
                "plan_critique": critique,
                "draft_attempts": ctx.state.get("draft_attempts", 1),
                "hitl_triggered": bool(ctx.state.get("hitl_triggered", False)),
                "human_decision": decision.model_dump(),
                "execution_result": execution_result,
                "async_memory_scheduled": memory_scheduled,
            }
            return Event(
                output=final_report,
                state={"final_report": final_report},
            )

    intake_node = FunctionNode(func=intake_router, name="intake_router")
    blocked_node = FunctionNode(func=blocked_response, name="blocked_response")
    clarify_node = FunctionNode(func=clarify_service, name="clarify_service")
    dispatch_node = FunctionNode(func=dispatch_investigation, name="dispatch_investigation")
    telemetry_node = FunctionNode(
        func=collect_telemetry, name="collect_telemetry", retry_config=retry_policy
    )
    knowledge_node = FunctionNode(
        func=collect_knowledge, name="collect_knowledge", retry_config=retry_policy
    )
    planner_node = FunctionNode(func=draft_remediation_plan, name="draft_remediation_plan")
    critic_node = FunctionNode(func=self_eval_critic, name="self_eval_critic")
    hitl_node = FunctionNode(
        func=human_approval_gate,
        name="human_approval_gate",
        rerun_on_resume=True,
    )
    execute_node = FunctionNode(func=execute_and_consolidate, name="execute_and_consolidate")

    return Workflow(
        name="acme_incident_triage_workflow",
        description=(
            "Multi-agent incident triage workflow with guardrail screening, parallel telemetry "
            "and runbook retrieval, Pro-tier RCA synthesis, self-eval critic loop, HITL "
            "approval gate, and async memory consolidation."
        ),
        edges=[
            ("START", intake_node),
            (
                intake_node,
                {
                    "blocked": blocked_node,
                    "clarify": clarify_node,
                    "investigate": dispatch_node,
                },
            ),
            (dispatch_node, (telemetry_node, knowledge_node)),
            ((telemetry_node, knowledge_node), join_evidence),
            (join_evidence, planner_node),
            (planner_node, critic_node),
            (
                critic_node,
                {
                    "revise": planner_node,
                    "hitl_gate": hitl_node,
                },
            ),
            (hitl_node, execute_node),
        ],
    )


def create_app(
    settings: AgentSettings | None = None,
    *,
    app_name: str | None = None,
    knowledge_store: PersistentKnowledgeStore | None = None,
    async_memory: AsyncMemoryConsolidator | None = None,
    redactor: PIIRedactor | None = None,
    attach_llm_summarizer: bool = True,
    simulate_initial_plan_defect: bool = False,
) -> AgentBundle:
    """Assemble the complete Google ADK ``App`` with plugins, compaction, cache, and HITL."""
    active_settings = settings or get_settings()
    active_redactor = redactor or PIIRedactor(
        project_id=active_settings.google_cloud_project,
        enable_cloud_dlp=active_settings.enable_cloud_dlp,
    )
    store = knowledge_store or get_knowledge_store()
    configure_knowledge_store(store)
    worker = async_memory or AsyncMemoryConsolidator(store, redactor=active_redactor)

    policy_plugin = SecurityPolicyPlugin(
        redactor=active_redactor,
        enable_model_armor=active_settings.enable_model_armor,
        model_armor_template_id=active_settings.model_armor_template_id,
    )
    audit_plugin = IntentOutcomeAuditPlugin(
        redactor=active_redactor,
        async_memory=worker,
    )
    context_filter_plugin = build_context_filter_plugin(active_settings)
    compaction_config = build_events_compaction_config(
        active_settings,
        attach_llm_summarizer=attach_llm_summarizer,
    )
    context_cache_config = build_context_cache_config(active_settings)

    workflow = build_incident_triage_workflow(
        active_settings,
        redactor=active_redactor,
        async_memory=worker,
        simulate_initial_plan_defect=simulate_initial_plan_defect,
    )
    coordinator = build_interactive_coordinator(active_settings)

    adk_app = App(
        name=app_name or active_settings.app_name,
        root_agent=workflow,
        plugins=[policy_plugin, audit_plugin, context_filter_plugin],
        events_compaction_config=compaction_config,
        context_cache_config=context_cache_config,
        resumability_config=ResumabilityConfig(is_resumable=True),
    )
    return AgentBundle(
        app=adk_app,
        workflow=workflow,
        coordinator=coordinator,
        policy_plugin=policy_plugin,
        audit_plugin=audit_plugin,
        async_memory=worker,
        knowledge_store=store,
        redactor=active_redactor,
        model_router=ModelRouter(active_settings),
    )


# Default ADK entrypoints discovered by `adk web`, `adk run`, and Agent Engine deployment.
_DEFAULT_BUNDLE = create_app(attach_llm_summarizer=False)
root_agent: Workflow = _DEFAULT_BUNDLE.workflow
coordinator_agent: Agent = _DEFAULT_BUNDLE.coordinator
app: App = _DEFAULT_BUNDLE.app
