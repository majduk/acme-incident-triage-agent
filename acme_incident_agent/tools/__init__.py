"""Domain-specific, schema-validated ADK tools with guided error recovery."""

from acme_incident_agent.tools.remediation_tools import (
    create_incident_ticket,
    scale_service_replicas,
    trigger_service_rollback,
)
from acme_incident_agent.tools.runbook_tools import (
    configure_knowledge_store,
    get_knowledge_store,
    lookup_past_incidents,
    search_incident_runbooks,
)
from acme_incident_agent.tools.telemetry_tools import (
    fetch_service_health_metrics,
    inspect_recent_deployments,
    query_recent_error_logs,
)

__all__ = [
    "configure_knowledge_store",
    "create_incident_ticket",
    "fetch_service_health_metrics",
    "get_knowledge_store",
    "inspect_recent_deployments",
    "lookup_past_incidents",
    "query_recent_error_logs",
    "scale_service_replicas",
    "search_incident_runbooks",
    "trigger_service_rollback",
]
