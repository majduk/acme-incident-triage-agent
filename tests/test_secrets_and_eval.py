"""Tests for Rubric Category 5: Secrets, Automated Golden Eval Suite & Repo Hygiene."""

from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from acme_incident_agent.secrets import SecretProvider, SecretRetrievalError, SecretValue
from eval.run_eval import run_golden_suite

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_secret_value_masks_repr_and_str() -> None:
    secret = SecretValue("synthetic-not-real-value-12345")
    assert "synthetic-not-real-value-12345" not in repr(secret)
    assert "synthetic-not-real-value-12345" not in str(secret)
    assert secret.get_secret_value() == "synthetic-not-real-value-12345"


def test_secret_provider_uses_secret_manager_and_caches() -> None:
    calls: list[str] = []

    class _FakeSecretClient:
        def access_secret_version(self, *, request: dict[str, str]):
            calls.append(request["name"])
            return SimpleNamespace(payload=SimpleNamespace(data=b"demo-secret-payload\n"))

    provider = SecretProvider(
        project_id="acme-shop-sandbox-001",
        use_secret_manager=True,
        client=_FakeSecretClient(),
    )
    first = provider.get_secret("acme-agent-gemini-api-key")
    second = provider.get_secret("acme-agent-gemini-api-key")
    assert first is not None and second is not None
    assert first.get_secret_value() == "demo-secret-payload"
    assert calls == [
        "projects/acme-shop-sandbox-001/secrets/acme-agent-gemini-api-key/versions/latest"
    ]


def test_secret_provider_env_fallback_and_missing_error(monkeypatch) -> None:
    monkeypatch.setenv("ACME_DEMO_TOKEN", "env-loaded-token")
    provider = SecretProvider(project_id="acme-shop-sandbox-001", use_secret_manager=False)
    loaded = provider.get_secret("unused-id", env_var="ACME_DEMO_TOKEN")
    assert loaded is not None
    assert loaded.get_secret_value() == "env-loaded-token"

    monkeypatch.delenv("ACME_MISSING_TOKEN", raising=False)
    with pytest.raises(SecretRetrievalError, match="Never hardcode credentials"):
        provider.get_secret("missing-secret", env_var="ACME_MISSING_TOKEN", required=True)

    # Vertex AI mode uses ADC directly without needing GOOGLE_API_KEY.
    assert provider.bootstrap_genai_environment(secret_name="any", use_vertexai=True) is True


async def test_golden_evaluation_suite_passes_all_cases() -> None:
    summary = await run_golden_suite()
    failed = [(r.case_id, r.failures) for r in summary.results if not r.passed]
    assert summary.suite_passed, f"Golden eval regressions: {failed}"
    assert summary.total_cases == 10
    assert summary.passed_cases == 10
    assert summary.avg_quality_score >= 0.90


def test_adk_evalset_json_is_valid() -> None:
    evalset_path = REPO_ROOT / "eval" / "incident_triage.evalset.json"
    data = json.loads(evalset_path.read_text(encoding="utf-8"))
    assert data["eval_set_id"] == "acme_incident_triage_evalset"
    assert len(data["eval_cases"]) >= 2


def test_repository_contains_no_hardcoded_secrets_or_private_keys() -> None:
    forbidden_patterns = [
        re.compile(r"AIza[0-9A-Za-z_-]{35}"),
        re.compile(r"gh[pousr]_[0-9A-Za-z]{20,}"),
        re.compile(r"sk-[A-Za-z0-9]{20,}"),
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ]
    scan_roots = [
        REPO_ROOT / "acme_incident_agent",
        REPO_ROOT / "eval",
        REPO_ROOT / "terraform",
        REPO_ROOT / ".github",
    ]
    files_to_scan = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "pyproject.toml",
        REPO_ROOT / "Makefile",
        REPO_ROOT / "Dockerfile",
        REPO_ROOT / ".env.example",
    ]
    for root in scan_roots:
        if root.exists():
            files_to_scan.extend(
                p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts
            )

    violations: list[str] = []
    for path in files_to_scan:
        if ".terraform" in path.parts:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for pat in forbidden_patterns:
            if pat.search(text):
                violations.append(f"{path.relative_to(REPO_ROOT)} matched {pat.pattern}")
    assert not violations, f"Security hygiene violations found: {violations}"
