.PHONY: install lint format test eval demo adk-web adk-eval tf-fmt tf-validate deploy-cloud-run deploy-agent-engine

PYTHON ?= .venv/bin/python
PYTEST ?= .venv/bin/pytest
RUFF ?= .venv/bin/ruff
ADK ?= .venv/bin/adk
PROJECT_ID ?= acme-shop-sandbox-001
REGION ?= us-central1
SERVICE_NAME ?= acme-incident-triage-agent

install:
	$(PYTHON) -m pip install -e ".[dev]"

lint:
	$(RUFF) check acme_incident_agent eval tests

format:
	$(RUFF) format acme_incident_agent eval tests

test:
	$(PYTEST) -m "not integration" -v

eval:
	$(PYTHON) -m eval.run_eval

demo:
	$(PYTHON) -m acme_incident_agent.main "checkout-api returning 503 errors for jordan.lee@example.com from 192.0.2.42" --auto-approve

adk-web:
	$(ADK) web .

adk-eval:
	$(ADK) eval acme_incident_agent eval/incident_triage.evalset.json

tf-fmt:
	terraform -chdir=terraform fmt -check -recursive

tf-validate:
	terraform -chdir=terraform init -backend=false -input=false
	terraform -chdir=terraform validate

deploy-cloud-run:
	$(ADK) deploy cloud_run \
		--project=$(PROJECT_ID) \
		--region=$(REGION) \
		--service_name=$(SERVICE_NAME) \
		--with_ui \
		acme_incident_agent

deploy-agent-engine:
	$(ADK) deploy agent_engine \
		--project=$(PROJECT_ID) \
		--region=$(REGION) \
		--display_name="Acme Shop Incident Triage Agent" \
		acme_incident_agent
