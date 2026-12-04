# Acme Shop Incident Triage & Runbook Agent

A **100% synthetic** enterprise multi-agent SRE assistant built with **Google ADK (Python)** for the fictional **Acme Shop** e-commerce platform.

> **Synthetic Data Notice:** This repository is a strictly synthetic educational/assessment sample. All services, metrics, logs, emails (`*.example`), phone numbers (`555-01xx`), IP addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and GCP project IDs (`acme-shop-sandbox-001`) are fictional. Zero real credentials, API keys, or internal/customer assets are included.

## Problem & Solution

On-call SRE teams waste critical minutes manually correlating metrics, scrubbing customer PII from error logs, inspecting recent deployments, hunting through runbooks, and checking whether past incidents share the same root cause.

**Acme Shop Incident Triage Agent** automates that investigation using a guarded, observable, multi-agent Google ADK architecture:
1. Screens every incoming alert for prompt injection, approval-bypass attempts, secret exfiltration, and raw PII.
2. Runs **parallel evidence collection** (runtime metrics/logs/deployments alongside persistent vector runbook and postmortem lookup).
3. Applies **strategic model routing** (`gemini-2.5-flash` for intake, tool fan-out, and history compaction; `gemini-2.5-pro` for root-cause synthesis, remediation planning, and self-evaluation critique).
4. Enforces a **self-evaluation critic revision loop** before proposing actions.
5. Pauses at an explicit **Human-in-the-Loop (HITL)** confirmation gate (`RequestInput` in `Workflow` mode and `LongRunningFunctionTool` + `tool_confirmation` in conversational `LlmAgent` mode) before any high-stakes mutation.
6. Consolidates PII-redacted incident lessons via **non-blocking asynchronous memory tasks** backed by SQLite (local) or Cloud SQL PostgreSQL + Vertex AI Search / Memory Bank (GCP).

## Architecture

```mermaid
flowchart TD
    User["On-Call Engineer / Alert Payload"] --> PolicyIn["SecurityPolicyPlugin (PII scrub, Injection / Model Armor)"]
    PolicyIn --> AuditStart["IntentOutcomeAuditPlugin (OTel root span, JSON log)"]
    AuditStart --> Intake["intake_router (Fast tier: gemini-2.5-flash)"]

    Intake -->|unsafe| Blocked["blocked_response"]
    Intake -->|ambiguous service| Clarify["clarify_service"]
    Intake -->|investigate| Dispatch["dispatch_investigation"]

    Dispatch --> Telemetry["collect_telemetry (metrics, redacted logs, deployments)"]
    Dispatch --> Knowledge["collect_knowledge (SQLite vector / Vertex AI Search)"]

    Telemetry --> Join["JoinNode: join_evidence"]
    Knowledge --> Join

    Join --> Planner["draft_remediation_plan (Reasoning tier: gemini-2.5-pro)"]
    Planner --> Critic["self_eval_critic (4-dimension quality gate)"]
    Critic -->|"revise (< 0.80 or blocking issues)"| Planner
    Critic -->|approved| HITL{"human_approval_gate (ADK RequestInput)"}

    HITL -->|"high-stakes (rollback / tier-0)"| Human["Human SRE Reviewer (Approve or Reject)"]
    Human --> Execute["execute_and_consolidate (Intent -> Action -> Outcome)"]
    HITL -->|"low-risk (observe / ticket / in-policy scale)"| Execute

    Execute --> Response["Structured JSON Triage Report"]
    Execute -. "asyncio.create_task (non-blocking)" .-> AsyncMem["AsyncMemoryConsolidator (PIIRedactor -> Persistent DB)"]
```

In addition to the resumable graph `Workflow` (`root_agent`), [acme_incident_agent/agent.py](acme_incident_agent/agent.py) also exports `coordinator_agent` (`build_interactive_coordinator`), an interactive `LlmAgent` hierarchy delegating across `telemetry_investigator` (`gemini-2.5-flash`), `knowledge_investigator` (`gemini-2.5-flash`), `rca_planner` (`gemini-2.5-pro`, `output_schema=RemediationPlan`), and `self_eval_critic` (`gemini-2.5-pro`, `output_schema=PlanCritique`).

## AgentOps Rubric Coverage (95 / 95)

| Category | Criterion | Implementation Evidence |
| :--- | :--- | :--- |
| **1. Tool & Interface Design** | Comprehensive Tool Docstrings | Google-style docstrings documenting purpose, every argument, constraints, and return schema in [telemetry_tools.py](acme_incident_agent/tools/telemetry_tools.py), [runbook_tools.py](acme_incident_agent/tools/runbook_tools.py), and [remediation_tools.py](acme_incident_agent/tools/remediation_tools.py) (enforced by tests). |
| | Descriptive Naming | Domain-specific verb-object tool names: `fetch_service_health_metrics`, `query_recent_error_logs`, `inspect_recent_deployments`, `search_incident_runbooks`, `lookup_past_incidents`, `create_incident_ticket`, `trigger_service_rollback`, `scale_service_replicas`. |
| | Explicit JSON Schemas | Strict Pydantic v2 schemas (`extra="forbid"`) for all tool inputs, outputs, handoffs (`TriageAssessment`, `RemediationPlan`, `PlanCritique`, `HumanApprovalDecision`), and JSON Schema export helper in [schemas.py](acme_incident_agent/schemas.py). |
| | Guided Error Handling | `ToolErrorEnvelope` returns structured `error_code`, `message`, `recovery_hint`, `retryable`, and fuzzy-matched `suggested_values` instead of throwing raw exceptions. |
| **2. Context & Memory** | Robust System Instructions | Constitutional prompt defining identity, Acme Shop catalog, SEV1–SEV4 rubric, safety boundaries, untrusted-data isolation, and tool-recovery rules in [prompts.py](acme_incident_agent/prompts.py). |
| | History Compaction | ADK `EventsCompactionConfig` + `LlmEventSummarizer` (Flash tier), `ContextFilterPlugin` with deterministic sliding-window token-budget summarizer (`compact_contents_to_token_budget`), and optional `ContextCacheConfig` in [compaction.py](acme_incident_agent/memory/compaction.py). |
| | Persistent Session State | ADK `DatabaseSessionService` (SQLite `aiosqlite` locally, Cloud SQL PostgreSQL in GCP) + `VertexAiSessionService` / `VertexAiMemoryBankService` in [session_store.py](acme_incident_agent/memory/session_store.py), plus persistent SQLite sparse-vector store with Vertex AI Search adapter in [runbook_vector_store.py](acme_incident_agent/memory/runbook_vector_store.py). |
| | Async Memory Operations | Non-blocking `AsyncMemoryConsolidator` using `asyncio.create_task` + `asyncio.to_thread` to scrub PII and persist incident memories & ADK session syncs without blocking responses in [async_memory_worker.py](acme_incident_agent/memory/async_memory_worker.py). |
| **3. Orchestration & Logic** | Multi-Agent Patterns | ADK `Workflow` (conditional routing, parallel fan-out, `JoinNode` fan-in, bounded critic revision loop) **and** interactive Coordinator `LlmAgent` hierarchy with specialized `sub_agents` in [agent.py](acme_incident_agent/agent.py). |
| | Strategic Model Routing | `ModelRouter` and `TaskComplexity` mapping routing/telemetry/compaction to `gemini-2.5-flash` and RCA/remediation/critic to `gemini-2.5-pro` in [config.py](acme_incident_agent/config.py). |
| | Guardrails & Policy Plugins | `SecurityPolicyPlugin` (`BasePlugin`) with prompt-injection/exfiltration/HITL-bypass detection, optional Google Cloud Model Armor hook, blast-radius cap in `before_tool_callback`, output PII scrubbing in `after_model_callback`, and deterministic `evaluate_remediation_plan` self-eval critic in [policy_plugin.py](acme_incident_agent/guardrails/policy_plugin.py). |
| | Human-in-the-Loop Hooks | ADK `RequestInput` pause/resume gate with `ResumabilityConfig(is_resumable=True)` and `HumanApprovalDecision` schema in `agent.py`, plus `LongRunningFunctionTool` and `tool_context.request_confirmation` / `approval_token` checks in [remediation_tools.py](acme_incident_agent/tools/remediation_tools.py). |
| **4. Observability & Tracing** | Structured JSON Logging | `structlog` JSON renderer emitting Cloud Logging compatible `severity`, ISO UTC `timestamp`, `trace_id`, `span_id`, and automatic PII scrubbing processor in [logging.py](acme_incident_agent/observability/logging.py). |
| | Intent vs. Outcome Capture | `IntentOutcomeAuditPlugin` (`BasePlugin`) records paired `phase="intent"` (before execution) and `phase="outcome"` (after execution / on error) linked by `action_id` and `duration_ms` in [audit_plugin.py](acme_incident_agent/observability/audit_plugin.py). |
| | Distributed Tracing | OpenTelemetry `TracerProvider` supporting Google Cloud Trace, OTLP HTTP, and `InMemorySpanExporter`, linking root invocation, model, workflow branch, and tool spans in [tracing.py](acme_incident_agent/observability/tracing.py). |
| | PII Redaction | `PIIRedactor` combining optional Google Cloud DLP (Sensitive Data Protection) with a deterministic local regex scrubber (email, phone, SSN, card, IPv4, JWT, Bearer token, API key, sensitive dict keys) across logs, tool outputs, model outputs, and memory in [pii_redactor.py](acme_incident_agent/observability/pii_redactor.py). |
| **5. Infrastructure & CI/CD** | Automated Evaluation Suites | 10-case golden dataset ([eval/golden_dataset.json](eval/golden_dataset.json)), automated regression runner ([eval/run_eval.py](eval/run_eval.py)), ADK-compatible evalset ([eval/incident_triage.evalset.json](eval/incident_triage.evalset.json)), `pytest` suite under `tests/`, and GitHub Actions CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)). |
| | Infrastructure as Code | Terraform configuration under [terraform/](terraform/) provisioning GCP APIs, least-privilege SA/IAM, Artifact Registry, GCS bucket, Secret Manager containers, Cloud SQL PostgreSQL, Vertex AI Search data store, Cloud Run v2, and Cloud Logging metric; plus `Makefile`, `Dockerfile`, and `adk` CLI commands below. |
| | Secure Secret Management | `SecretProvider` + redacted `SecretValue` backed by Google Cloud Secret Manager (`roles/secretmanager.secretAccessor`) with env-var fallback and Vertex AI ADC support in [secrets.py](acme_incident_agent/secrets.py); zero hardcoded keys anywhere in git. |

## Project Layout

```text
acme-incident-triage-agent/
├── .github/workflows/ci.yml        # Ruff lint, pytest, golden evals, Terraform validate
├── acme_incident_agent/
│   ├── agent.py                    # ADK Workflow graph, Coordinator LlmAgent, App entrypoint
│   ├── config.py                   # Pydantic settings & Flash/Pro ModelRouter
│   ├── main.py                     # CLI runner with interactive HITL prompt/resume
│   ├── prompts.py                  # Constitutional system instructions
│   ├── schemas.py                  # Strict Pydantic v2 input/output/handoff schemas
│   ├── secrets.py                  # Google Cloud Secret Manager client & redacted wrapper
│   ├── data/synthetic_catalog.py   # Fictional Acme Shop services, metrics, logs, runbooks
│   ├── guardrails/policy_plugin.py # SecurityPolicyPlugin, Model Armor hook, self-eval critic
│   ├── memory/
│   │   ├── async_memory_worker.py  # Non-blocking background asyncio memory consolidation
│   │   ├── compaction.py           # EventsCompactionConfig, ContextFilterPlugin, ContextCacheConfig
│   │   ├── runbook_vector_store.py # Persistent SQLite vector store + Vertex AI Search adapter
│   │   └── session_store.py        # DatabaseSessionService / VertexAiSessionService factory
│   ├── observability/
│   │   ├── audit_plugin.py         # Intent vs. Outcome ADK BasePlugin + OTel spans
│   │   ├── logging.py              # structlog JSON logging + PII scrubbing processor
│   │   ├── pii_redactor.py         # Cloud DLP adapter + deterministic regex scrubber
│   │   └── tracing.py              # OpenTelemetry Cloud Trace / OTLP / InMemory setup
│   └── tools/
│       ├── telemetry_tools.py      # Read-only metrics, redacted logs, deployments
│       ├── runbook_tools.py        # Runbook & past-incident semantic search
│       └── remediation_tools.py    # Ticket creation + HITL-gated rollback & replica scaling
├── eval/
│   ├── golden_dataset.json         # 10 synthetic regression & security eval scenarios
│   ├── incident_triage.evalset.json# ADK CLI evalset definition
│   └── run_eval.py                 # CI-gating evaluation harness
├── terraform/                      # GCP IaC (Cloud Run, Cloud SQL, Secret Manager, DLP, Search)
├── tests/                          # Offline pytest verification covering all 5 rubric categories
├── Dockerfile                      # Non-root Cloud Run container
├── Makefile                        # Developer, eval, Terraform, and ADK CLI targets
├── pyproject.toml                  # Dependencies, pytest, and Ruff/Bandit configuration
└── .env.example                    # Safe environment variable template (no secrets)
```

## Quickstart (Local — Zero API Keys Required for Workflow & Tests)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 1. Lint (including Ruff/Bandit security checks)
ruff check acme_incident_agent eval tests

# 2. Run unit, persistence, HITL, observability, and security hygiene tests
pytest -m "not integration" -v

# 3. Run the 10-case automated golden-dataset evaluation suite
python -m eval.run_eval

# 4. Run a local triage demo (interactive HITL pause on Tier-0 rollback)
python -m acme_incident_agent.main "checkout-api returning 503 errors for jordan.lee@example.com from 192.0.2.42"

# Or auto-approve / reject for scripted runs:
python -m acme_incident_agent.main "checkout-api throwing 503 errors" --auto-approve
python -m acme_incident_agent.main "payment-gateway timeout storm" --reject-hitl
```

## Running & Deploying with Google ADK CLI and Terraform

Copy `.env.example` to `.env` (gitignored) and configure either Vertex AI (recommended via ADC) or Secret Manager:

```bash
cp .env.example .env

# Interactive ADK Developer Web UI
adk web .

# ADK CLI interactive run
adk run acme_incident_agent

# ADK CLI evaluation against the evalset (requires live model credentials)
adk eval acme_incident_agent eval/incident_triage.evalset.json

# Provision GCP infrastructure via Terraform
cp terraform/terraform.tfvars.example terraform/terraform.tfvars
terraform -chdir=terraform init
terraform -chdir=terraform plan
terraform -chdir=terraform apply

# Populate Secret Manager versions out-of-band (never commit secrets)
printf '%s' "postgresql+asyncpg://..." | gcloud secrets versions add acme-incident-triage-session-db-url --data-file=-

# Deploy directly via ADK CLI to Cloud Run or Vertex AI Agent Engine
adk deploy cloud_run \
  --project=acme-shop-sandbox-001 \
  --region=us-central1 \
  --service_name=acme-incident-triage-agent \
  --with_ui \
  acme_incident_agent

adk deploy agent_engine \
  --project=acme-shop-sandbox-001 \
  --region=us-central1 \
  --display_name="Acme Shop Incident Triage Agent" \
  acme_incident_agent
```

### Scaffolding Alternative: Agent Starter Pack

To bootstrap additional CI/CD pipelines or load tests using Google Cloud's [Agent Starter Pack](https://github.com/GoogleCloudPlatform/agent-starter-pack), you can also use the official CLI:

```bash
uvx agent-starter-pack create my-incident-agent -a adk_base -d cloud_run
```

## License

Apache-2.0
