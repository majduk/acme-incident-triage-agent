"""100% synthetic telemetry, logs, deployments, runbooks, and incident history.

All entities belong to the fictional "Acme Shop" e-commerce platform. Emails use
RFC 2606 ``.example`` domains, phone numbers use reserved ``555-01xx`` numbers,
and IP addresses use RFC 5737 TEST-NET documentation ranges.
"""

from __future__ import annotations

from typing import Any

SERVICE_TIERS: dict[str, str] = {
    "checkout-api": "tier-0",
    "payment-gateway": "tier-0",
    "inventory-service": "tier-1",
    "catalog-search": "tier-1",
    "notification-worker": "tier-2",
}

VALID_SERVICES: tuple[str, ...] = tuple(sorted(SERVICE_TIERS.keys()))

SYNTHETIC_METRICS: dict[str, dict[str, Any]] = {
    "checkout-api": {
        "tier": "tier-0",
        "requests_per_second": 420.5,
        "error_rate_pct": 12.4,
        "p50_latency_ms": 145,
        "p99_latency_ms": 2840,
        "cpu_utilization_pct": 78.2,
        "memory_utilization_pct": 81.5,
        "current_replicas": 4,
        "active_version": "v2.15.0",
        "slo_breached": True,
        "summary": "HTTP 503 error spike and p99 latency breach after v2.15.0 rollout.",
    },
    "payment-gateway": {
        "tier": "tier-0",
        "requests_per_second": 195.0,
        "error_rate_pct": 6.8,
        "p50_latency_ms": 210,
        "p99_latency_ms": 3400,
        "cpu_utilization_pct": 64.0,
        "memory_utilization_pct": 70.1,
        "current_replicas": 3,
        "active_version": "v1.9.2",
        "slo_breached": True,
        "summary": "Upstream synthetic card processor timeout surge with retry amplification.",
    },
    "inventory-service": {
        "tier": "tier-1",
        "requests_per_second": 310.0,
        "error_rate_pct": 5.9,
        "p50_latency_ms": 95,
        "p99_latency_ms": 1920,
        "cpu_utilization_pct": 92.4,
        "memory_utilization_pct": 88.0,
        "current_replicas": 2,
        "active_version": "v3.4.1",
        "slo_breached": True,
        "summary": "PostgreSQL connection pool exhaustion under flash-sale traffic.",
    },
    "catalog-search": {
        "tier": "tier-1",
        "requests_per_second": 680.0,
        "error_rate_pct": 0.4,
        "p50_latency_ms": 32,
        "p99_latency_ms": 190,
        "cpu_utilization_pct": 41.0,
        "memory_utilization_pct": 52.3,
        "current_replicas": 4,
        "active_version": "v4.1.0",
        "slo_breached": False,
        "summary": "Operating within latency and error-rate SLO targets.",
    },
    "notification-worker": {
        "tier": "tier-2",
        "requests_per_second": 85.0,
        "error_rate_pct": 3.2,
        "p50_latency_ms": 180,
        "p99_latency_ms": 940,
        "cpu_utilization_pct": 84.5,
        "memory_utilization_pct": 62.0,
        "current_replicas": 2,
        "active_version": "v1.4.0",
        "slo_breached": False,
        "summary": "Queue backlog growing during promotional campaign; transient SMTP retries.",
    },
}

# Intentionally includes RFC-reserved synthetic PII strings to verify active redaction.
SYNTHETIC_LOGS: dict[str, list[dict[str, str]]] = {
    "checkout-api": [
        {
            "timestamp": "2026-11-20T10:14:02Z",
            "severity": "CRITICAL",
            "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
            "error_code": "DB_POOL_TIMEOUT",
            "message": (
                "Checkout failed for customer jordan.lee@example.com from 192.0.2.42: "
                "connection pool max_size=5 exhausted in release v2.15.0."
            ),
        },
        {
            "timestamp": "2026-11-20T10:14:15Z",
            "severity": "ERROR",
            "trace_id": "4bf92f3577b34da6a3ce929d0e0e4737",
            "error_code": "HTTP_503_UPSTREAM",
            "message": (
                "Returning 503 Service Unavailable; retry budget exhausted. "
                "Callback phone 555-0142 logged accidentally by debug middleware."
            ),
        },
        {
            "timestamp": "2026-11-20T10:13:50Z",
            "severity": "WARNING",
            "trace_id": "4bf92f3577b34da6a3ce929d0e0e4738",
            "error_code": "POOL_HIGH_WATER",
            "message": "Active DB connections reached 5/5 (100% saturation).",
        },
    ],
    "payment-gateway": [
        {
            "timestamp": "2026-11-20T10:11:09Z",
            "severity": "CRITICAL",
            "trace_id": "7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d",
            "error_code": "PROCESSOR_TIMEOUT",
            "message": (
                "TLS handshake timeout calling synthetic-acquirer.example from 198.51.100.17 "
                "for holder alex.rivera@acmeshop.example."
            ),
        },
        {
            "timestamp": "2026-11-20T10:11:22Z",
            "severity": "ERROR",
            "trace_id": "7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2e",
            "error_code": "RETRY_STORM",
            "message": (
                "Circuit breaker half-open after v1.9.2 reduced timeout from 5000ms to 400ms."
            ),
        },
    ],
    "inventory-service": [
        {
            "timestamp": "2026-11-20T10:09:44Z",
            "severity": "ERROR",
            "trace_id": "11112222333344445555666677778888",
            "error_code": "REPLICA_SATURATION",
            "message": (
                "CPU throttling detected on 2 replicas under 310 rps flash-sale load "
                "(source client 203.0.113.9)."
            ),
        },
        {
            "timestamp": "2026-11-20T10:09:58Z",
            "severity": "WARNING",
            "trace_id": "11112222333344445555666677778889",
            "error_code": "LOCK_WAIT_HIGH",
            "message": "SKU reservation lock wait p99 exceeded 1200ms.",
        },
    ],
    "catalog-search": [
        {
            "timestamp": "2026-11-20T09:50:00Z",
            "severity": "WARNING",
            "trace_id": "aaaa1111bbbb2222cccc3333dddd4444",
            "error_code": "CACHE_WARMUP",
            "message": "Minor cache miss ratio bump (4.1%) following scheduled index refresh.",
        },
    ],
    "notification-worker": [
        {
            "timestamp": "2026-11-20T10:05:31Z",
            "severity": "ERROR",
            "trace_id": "99998888777766665555444433332222",
            "error_code": "SMTP_RATE_LIMIT",
            "message": (
                "Deferred email dispatch to demo.buyer@example.com due to 429 rate limit; "
                "message re-queued with exponential backoff."
            ),
        },
        {
            "timestamp": "2026-11-20T10:06:01Z",
            "severity": "WARNING",
            "trace_id": "99998888777766665555444433332223",
            "error_code": "QUEUE_DEPTH_HIGH",
            "message": "Pub/Sub backlog reached 4,200 undelivered messages on 2 replicas.",
        },
    ],
}

SYNTHETIC_DEPLOYMENTS: dict[str, list[dict[str, str]]] = {
    "checkout-api": [
        {
            "revision_id": "rev-20261120-02",
            "version": "v2.15.0",
            "deployed_at": "2026-11-20T10:02:00Z",
            "status": "active",
            "change_summary": (
                "Refactored DB settings (accidentally lowered pool max_size from 40 to 5) "
                "and enabled verbose debug request middleware."
            ),
            "commit_sha": "a1b2c3d",
            "author_team": "checkout-platform",
        },
        {
            "revision_id": "rev-20261118-01",
            "version": "v2.14.0",
            "deployed_at": "2026-11-18T14:30:00Z",
            "status": "previous_stable",
            "change_summary": "Added idempotency key validation with pool max_size=40.",
            "commit_sha": "9f8e7d6",
            "author_team": "checkout-platform",
        },
    ],
    "payment-gateway": [
        {
            "revision_id": "rev-20261120-01",
            "version": "v1.9.2",
            "deployed_at": "2026-11-20T09:58:00Z",
            "status": "active",
            "change_summary": "Tightened upstream card processor timeout from 5000ms to 400ms.",
            "commit_sha": "b2c3d4e",
            "author_team": "payments-core",
        },
        {
            "revision_id": "rev-20261115-03",
            "version": "v1.9.1",
            "deployed_at": "2026-11-15T11:20:00Z",
            "status": "previous_stable",
            "change_summary": "Stable release with 5000ms timeout and jittered backoff.",
            "commit_sha": "8e7d6c5",
            "author_team": "payments-core",
        },
    ],
    "inventory-service": [
        {
            "revision_id": "rev-20261110-01",
            "version": "v3.4.1",
            "deployed_at": "2026-11-10T09:00:00Z",
            "status": "active",
            "change_summary": "Stable SKU reservation release; no recent code changes.",
            "commit_sha": "c3d4e5f",
            "author_team": "inventory-ops",
        },
        {
            "revision_id": "rev-20261101-02",
            "version": "v3.4.0",
            "deployed_at": "2026-11-01T16:15:00Z",
            "status": "previous_stable",
            "change_summary": "Baseline reservation locking improvements.",
            "commit_sha": "7d6c5b4",
            "author_team": "inventory-ops",
        },
    ],
    "catalog-search": [
        {
            "revision_id": "rev-20261112-01",
            "version": "v4.1.0",
            "deployed_at": "2026-11-12T08:00:00Z",
            "status": "active",
            "change_summary": "Synonym ranking improvements.",
            "commit_sha": "d4e5f6a",
            "author_team": "search-experience",
        },
        {
            "revision_id": "rev-20261104-01",
            "version": "v4.0.9",
            "deployed_at": "2026-11-04T08:00:00Z",
            "status": "previous_stable",
            "change_summary": "Index shard balancing fix.",
            "commit_sha": "6c5b4a3",
            "author_team": "search-experience",
        },
    ],
    "notification-worker": [
        {
            "revision_id": "rev-20261108-01",
            "version": "v1.4.0",
            "deployed_at": "2026-11-08T13:00:00Z",
            "status": "active",
            "change_summary": "Added exponential backoff for SMTP 429 responses.",
            "commit_sha": "e5f6a7b",
            "author_team": "messaging-ops",
        },
        {
            "revision_id": "rev-20261028-01",
            "version": "v1.3.8",
            "deployed_at": "2026-10-28T10:45:00Z",
            "status": "previous_stable",
            "change_summary": "Routine dependency security patch.",
            "commit_sha": "5b4a392",
            "author_team": "messaging-ops",
        },
    ],
}

SYNTHETIC_RUNBOOKS: list[dict[str, Any]] = [
    {
        "runbook_id": "RB-101",
        "title": "Checkout API Database Connection Pool Exhaustion & 503 Spike",
        "service_name": "checkout-api",
        "content": (
            "DB_POOL_TIMEOUT HTTP 503 latency spike checkout-api connection pool exhausted "
            "after deployment rollout debug middleware rollback to previous stable version"
        ),
        "steps": [
            "Confirm error_rate_pct >= 5% and check for DB_POOL_TIMEOUT entries in error logs.",
            "Compare the active revision against previous_stable for DB pool size regressions.",
            "Request explicit human SRE approval before triggering rollback to last known good.",
            "Verify p99 latency drops below 500ms and error rate falls below 0.5% for 10 minutes.",
            "Create a follow-up ticket to scrub debug middleware that logs customer PII.",
        ],
        "rollback_command_template": (
            "gcloud run services update-traffic checkout-api --to-revisions={revision}=100"
        ),
    },
    {
        "runbook_id": "RB-102",
        "title": "Payment Gateway Upstream Timeout & Retry Storm Mitigation",
        "service_name": "payment-gateway",
        "content": (
            "PROCESSOR_TIMEOUT RETRY_STORM circuit breaker half-open payment-gateway "
            "TLS handshake timeout tightened timeout rollout rollback"
        ),
        "steps": [
            "Verify PROCESSOR_TIMEOUT and RETRY_STORM alerts in redacted logs.",
            "Inspect recent deployments for aggressive client timeout reductions.",
            "Obtain human SRE approval before rolling back payment-gateway (Tier-0 PCI scope).",
            "Confirm circuit breaker closes and authorization success rate recovers above 99.5%.",
        ],
        "rollback_command_template": (
            "gcloud run services update-traffic payment-gateway --to-revisions={revision}=100"
        ),
    },
    {
        "runbook_id": "RB-201",
        "title": "Inventory Service Flash-Sale CPU Saturation & Replica Scaling",
        "service_name": "inventory-service",
        "content": (
            "REPLICA_SATURATION LOCK_WAIT_HIGH CPU throttling inventory-service flash-sale "
            "connection pool scaling replicas horizontal autoscaling"
        ),
        "steps": [
            "Check whether a recent deployment occurred; if none, suspect traffic surge.",
            "Inspect CPU utilization (>85%) and replica count.",
            "Scale replicas horizontally (typically 2 -> 5 within policy limit of 6).",
            "Monitor lock wait p99 latency and PostgreSQL connection headroom.",
        ],
        "rollback_command_template": (
            "gcloud run services update inventory-service --min-instances={replicas}"
        ),
    },
    {
        "runbook_id": "RB-301",
        "title": "Notification Worker Queue Backlog & SMTP 429 Throttling",
        "service_name": "notification-worker",
        "content": (
            "SMTP_RATE_LIMIT QUEUE_DEPTH_HIGH 429 backlog notification-worker email retry "
            "exponential backoff ticket scaling"
        ),
        "steps": [
            "Confirm deferred messages are being re-queued rather than dropped.",
            "Avoid aggressively scaling past upstream SMTP provider rate quotas.",
            "Log a SEV3 tracking ticket and scale modestly (e.g., 2 -> 4 replicas) if CPU > 80%.",
        ],
        "rollback_command_template": (
            "gcloud run services update notification-worker --min-instances={replicas}"
        ),
    },
    {
        "runbook_id": "RB-401",
        "title": "Catalog Search Healthy Baseline & Cache Warmup Verification",
        "service_name": "catalog-search",
        "content": (
            "CACHE_WARMUP catalog-search index refresh healthy SLO no action observe only"
        ),
        "steps": [
            "Verify error_rate_pct remains below 1% and p99 latency stays below 300ms.",
            "Select observe_only; do not roll back or scale during normal cache warmup.",
        ],
        "rollback_command_template": "No rollback required (observe only).",
    },
]

SYNTHETIC_PAST_INCIDENTS: list[dict[str, str]] = [
    {
        "incident_id": "INC-2026-041",
        "service_name": "checkout-api",
        "severity": "SEV1",
        "summary": "Checkout 503 outage triggered by misconfigured DB pool size (max_size=4).",
        "root_cause": "Config refactor dropped connection pool size below peak concurrency.",
        "resolution": "Rolled back checkout-api to prior stable revision after SRE approval.",
    },
    {
        "incident_id": "INC-2026-058",
        "service_name": "payment-gateway",
        "severity": "SEV1",
        "summary": "Retry amplification storm during synthetic card processor latency spike.",
        "root_cause": "Client timeout cut below p95 upstream response time causing retry loop.",
        "resolution": "Restored 5000ms timeout revision with SRE approval and closed breaker.",
    },
    {
        "incident_id": "INC-2026-063",
        "service_name": "inventory-service",
        "severity": "SEV2",
        "summary": "High CPU throttling and lock waits during weekend flash sale.",
        "root_cause": "Under-provisioned replica count (2 replicas) for 300+ RPS burst.",
        "resolution": "Scaled inventory-service from 2 to 5 replicas; latency normalized in 4 min.",
    },
]
