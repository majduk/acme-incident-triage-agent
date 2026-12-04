"""Secure secret management backed by Google Cloud Secret Manager.

No credentials or API keys are hardcoded in source control. In production
(`USE_SECRET_MANAGER=true`), secrets are retrieved via IAM-authenticated calls
to Google Cloud Secret Manager using Application Default Credentials (ADC).
In local development, environment variables are read via explicit allow-listed names.
"""

from __future__ import annotations

import os
from typing import Any, Protocol


class SecretRetrievalError(RuntimeError):
    """Raised when a required secret cannot be loaded safely."""


class _SecretManagerClientProtocol(Protocol):
    def access_secret_version(self, *, request: dict[str, str]) -> Any: ...


class SecretValue:
    """Wrapper that prevents accidental secret leakage in logs or repr()."""

    def __init__(self, raw_value: str) -> None:
        self._raw_value = raw_value

    def get_secret_value(self) -> str:
        """Return the underlying secret string only at the point of use."""
        return self._raw_value

    def __repr__(self) -> str:
        return "SecretValue('***REDACTED***')"

    def __str__(self) -> str:
        return "***REDACTED***"


class SecretProvider:
    """Loads runtime secrets from GCP Secret Manager with local env fallback."""

    def __init__(
        self,
        *,
        project_id: str,
        use_secret_manager: bool = False,
        client: _SecretManagerClientProtocol | None = None,
    ) -> None:
        self._project_id = project_id
        self._use_secret_manager = use_secret_manager
        self._client = client
        self._cache: dict[str, SecretValue] = {}

    def _get_client(self) -> _SecretManagerClientProtocol:
        if self._client is not None:
            return self._client
        try:
            from google.cloud import secretmanager  # type: ignore[import-not-found]
        except ImportError as exc:
            raise SecretRetrievalError(
                "google-cloud-secret-manager is required when USE_SECRET_MANAGER=true. "
                "Install optional dependencies with: pip install -e '.[gcp]'"
            ) from exc
        self._client = secretmanager.SecretManagerServiceClient()
        return self._client

    def get_secret(
        self,
        secret_name: str,
        *,
        env_var: str | None = None,
        version: str = "latest",
        required: bool = True,
    ) -> SecretValue | None:
        """Retrieve a secret by Secret Manager ID or local environment variable.

        Args:
            secret_name: Secret ID in Google Cloud Secret Manager (not a raw value).
            env_var: Optional environment variable checked when Secret Manager is disabled.
            version: Secret Manager version alias or numeric string. Defaults to ``latest``.
            required: When True, raises ``SecretRetrievalError`` if unavailable.

        Returns:
            A redacted ``SecretValue`` wrapper, or ``None`` if optional and unset.
        """
        cache_key = f"{secret_name}:{version}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        raw_value: str | None = None
        if self._use_secret_manager:
            resource_name = (
                f"projects/{self._project_id}/secrets/{secret_name}/versions/{version}"
            )
            try:
                response = self._get_client().access_secret_version(
                    request={"name": resource_name}
                )
                raw_value = response.payload.data.decode("utf-8").strip()
            except SecretRetrievalError:
                raise
            except Exception as exc:
                raise SecretRetrievalError(
                    f"Failed to access secret '{secret_name}' (version '{version}') "
                    f"in project '{self._project_id}'. Verify IAM role "
                    "'roles/secretmanager.secretAccessor' and ADC credentials."
                ) from exc
        elif env_var:
            raw_value = os.environ.get(env_var, "").strip() or None

        if not raw_value:
            if required:
                source_hint = (
                    f"Secret Manager secret '{secret_name}'"
                    if self._use_secret_manager
                    else f"environment variable '{env_var or secret_name}'"
                )
                raise SecretRetrievalError(
                    f"Missing required secret from {source_hint}. "
                    "Never hardcode credentials in code or git."
                )
            return None

        wrapped = SecretValue(raw_value)
        self._cache[cache_key] = wrapped
        return wrapped

    def bootstrap_genai_environment(
        self,
        *,
        secret_name: str,
        use_vertexai: bool,
    ) -> bool:
        """Ensure authentication is ready before invoking Gemini models.

        When Vertex AI is enabled, Application Default Credentials (ADC) are used
        directly with zero API keys. When using the Gemini API directly, loads
        ``GOOGLE_API_KEY`` from Secret Manager if enabled.

        Returns:
            True if a credential source is configured, False if running offline/mocked.
        """
        if use_vertexai:
            return True
        if os.environ.get("GOOGLE_API_KEY"):
            return True
        if not self._use_secret_manager:
            return False
        secret = self.get_secret(secret_name, env_var="GOOGLE_API_KEY", required=True)
        if secret is not None:
            os.environ["GOOGLE_API_KEY"] = secret.get_secret_value()
            return True
        return False

    def clear_cache(self) -> None:
        """Clear in-memory cached secret references."""
        self._cache.clear()
