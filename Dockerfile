FROM python:3.13-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8080

WORKDIR /app

# Create a non-root user for hardened Cloud Run execution.
RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser

COPY pyproject.toml README.md ./
COPY acme_incident_agent ./acme_incident_agent
COPY eval ./eval

RUN pip install --upgrade pip && pip install ".[gcp]" && chown -R appuser:appgroup /app

USER appuser

EXPOSE 8080

# Serves the ADK API/Web interface using the package's exported `app` and `root_agent`.
CMD ["sh", "-c", "adk api_server --host 0.0.0.0 --port ${PORT} ."]
