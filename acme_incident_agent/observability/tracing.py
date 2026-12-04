"""OpenTelemetry distributed tracing setup with Cloud Trace / OTLP / in-memory exporters."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SimpleSpanProcessor,
    SpanExporter,
)
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import Status, StatusCode, Tracer

_PROVIDER: TracerProvider | None = None


def configure_tracing(
    *,
    service_name: str = "acme-incident-triage-agent",
    project_id: str = "acme-shop-sandbox-001",
    enable_cloud_trace: bool = False,
    otlp_endpoint: str = "",
    exporter: SpanExporter | None = None,
) -> tuple[TracerProvider, InMemorySpanExporter | None]:
    """Configure an OpenTelemetry ``TracerProvider`` and attach the selected exporter.

    Priority order:
    1. Explicit ``exporter`` (useful for deterministic unit tests).
    2. Google Cloud Trace exporter when ``enable_cloud_trace=True``.
    3. OTLP HTTP/gRPC exporter when ``otlp_endpoint`` is set.
    4. Local ``InMemorySpanExporter`` so spans are always inspectable without stdout noise.
    """
    global _PROVIDER
    resource = Resource.create(
        {
            "service.name": service_name,
            "service.version": "0.1.0",
            "cloud.provider": "gcp",
            "cloud.account.id": project_id,
        }
    )
    provider = TracerProvider(resource=resource)
    in_memory: InMemorySpanExporter | None = None

    if exporter is not None:
        provider.add_span_processor(SimpleSpanProcessor(exporter))
        if isinstance(exporter, InMemorySpanExporter):
            in_memory = exporter
    elif enable_cloud_trace:
        try:
            from opentelemetry.exporter.cloud_trace import (  # type: ignore[import-not-found]
                CloudTraceSpanExporter,
            )

            provider.add_span_processor(
                BatchSpanProcessor(CloudTraceSpanExporter(project_id=project_id))
            )
        except ImportError:
            in_memory = InMemorySpanExporter()
            provider.add_span_processor(SimpleSpanProcessor(in_memory))
    elif otlp_endpoint:
        try:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import (  # type: ignore[import-not-found]
                OTLPSpanExporter,
            )

            provider.add_span_processor(
                BatchSpanProcessor(OTLPSpanExporter(endpoint=otlp_endpoint))
            )
        except ImportError:
            in_memory = InMemorySpanExporter()
            provider.add_span_processor(SimpleSpanProcessor(in_memory))
    else:
        in_memory = InMemorySpanExporter()
        provider.add_span_processor(SimpleSpanProcessor(in_memory))

    _PROVIDER = provider
    # OpenTelemetry only allows setting the global provider once; handle subsequent calls cleanly.
    current = trace.get_tracer_provider()
    if isinstance(current, trace.ProxyTracerProvider):
        trace.set_tracer_provider(provider)
    return provider, in_memory


def get_tracer(name: str = "acme_incident_agent") -> Tracer:
    """Return a tracer backed by the configured provider."""
    if _PROVIDER is not None:
        return _PROVIDER.get_tracer(name)
    return trace.get_tracer(name)


@contextmanager
def traced_span(
    name: str,
    attributes: dict[str, Any] | None = None,
    tracer_name: str = "acme_incident_agent",
) -> Iterator[trace.Span]:
    """Start a linked child span, record exceptions, and close cleanly."""
    tracer = get_tracer(tracer_name)
    with tracer.start_as_current_span(name) as span:
        if attributes:
            for key, value in attributes.items():
                if isinstance(value, (str, bool, int, float)):
                    span.set_attribute(key, value)
                elif value is not None:
                    span.set_attribute(key, str(value))
        try:
            yield span
        except Exception as exc:
            span.record_exception(exc)
            span.set_status(Status(StatusCode.ERROR, str(exc)))
            raise
