"""Active PII & secret redaction for logging, tool outputs, and memory pipelines.

Supports two backends:
1. **Google Cloud DLP (Sensitive Data Protection)** when ``enable_cloud_dlp=True``
   and ``google-cloud-dlp`` is installed.
2. **Deterministic local regex scrubber** always applied as defense-in-depth (and
   offline/CI fallback), scrubbing emails, phone numbers, SSNs, payment card numbers,
   IPv4 addresses, JWTs, bearer tokens, and generic API keys/secrets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Protocol


class _DlpClientProtocol(Protocol):
    def deidentify_content(self, *, request: dict[str, Any]) -> Any: ...


@dataclass(frozen=True)
class RedactionResult:
    """Result of scrubbing a string, including counts per finding type."""

    redacted_text: str
    redactions_by_type: dict[str, int] = field(default_factory=dict)
    used_cloud_dlp: bool = False

    @property
    def total_redactions(self) -> int:
        return sum(self.redactions_by_type.values())


# Ordered from most specific (tokens/cards/emails) to broader numeric patterns.
_REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "JWT_TOKEN",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[REDACTED_JWT]",
    ),
    (
        "BEARER_TOKEN",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"),
        "Bearer [REDACTED_TOKEN]",
    ),
    (
        "API_KEY",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?"
            r"([A-Za-z0-9._~+/=-]{8,})['\"]?"
        ),
        "[REDACTED_SECRET]",
    ),
    (
        "EMAIL_ADDRESS",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "SSN",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_SSN]",
    ),
    (
        "CREDIT_CARD",
        re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
        "[REDACTED_CARD]",
    ),
    (
        "IPV4_ADDRESS",
        re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
        "[REDACTED_IP]",
    ),
    (
        "PHONE_NUMBER",
        re.compile(r"(?<!\w)(?:\+?\d{1,2}[-\s.])?(?:\(\d{3}\)|\d{3})?[-\s.]?\d{3}-\d{4}\b"),
        "[REDACTED_PHONE]",
    ),
)

_SENSITIVE_KEY_NAMES = frozenset(
    {
        "api_key",
        "authorization",
        "password",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "private_key",
        "credit_card",
        "ssn",
    }
)


class PIIRedactor:
    """Scrubs sensitive data before persistence in logs, traces, or long-term memory."""

    def __init__(
        self,
        *,
        project_id: str = "acme-shop-sandbox-001",
        enable_cloud_dlp: bool = False,
        dlp_client: _DlpClientProtocol | None = None,
    ) -> None:
        self._project_id = project_id
        self._enable_cloud_dlp = enable_cloud_dlp
        self._dlp_client = dlp_client

    def _apply_cloud_dlp(self, text: str) -> tuple[str, bool]:
        if not self._enable_cloud_dlp:
            return text, False
        client = self._dlp_client
        if client is None:
            try:
                from google.cloud import dlp_v2  # type: ignore[import-not-found]
            except ImportError:
                return text, False
            client = dlp_v2.DlpServiceClient()
            self._dlp_client = client

        parent = f"projects/{self._project_id}/locations/global"
        request = {
            "parent": parent,
            "inspect_config": {
                "info_types": [
                    {"name": "EMAIL_ADDRESS"},
                    {"name": "PHONE_NUMBER"},
                    {"name": "CREDIT_CARD_NUMBER"},
                    {"name": "US_SOCIAL_SECURITY_NUMBER"},
                    {"name": "IP_ADDRESS"},
                ]
            },
            "deidentify_config": {
                "info_type_transformations": {
                    "transformations": [
                        {
                            "primitive_transformation": {
                                "replace_with_info_type_config": {}
                            }
                        }
                    ]
                }
            },
            "item": {"value": text},
        }
        try:
            response = client.deidentify_content(request=request)
            return str(response.item.value), True
        except Exception:
            # Fail safe to deterministic local scrubber so redaction never silently drops.
            return text, False

    def redact_text(self, text: str) -> RedactionResult:
        """Scrub PII and secret tokens from a plain-text string."""
        if not text:
            return RedactionResult(redacted_text=text)

        working, used_dlp = self._apply_cloud_dlp(text)
        counts: dict[str, int] = {}
        for label, pattern, replacement in _REDACTION_PATTERNS:
            working, n = pattern.subn(replacement, working)
            if n > 0:
                counts[label] = counts.get(label, 0) + n
        return RedactionResult(
            redacted_text=working,
            redactions_by_type=counts,
            used_cloud_dlp=used_dlp,
        )

    def redact_value(self, value: Any) -> Any:
        """Recursively redact strings, dicts, lists, and tuples."""
        if isinstance(value, str):
            return self.redact_text(value).redacted_text
        if isinstance(value, dict):
            sanitized: dict[Any, Any] = {}
            for k, v in value.items():
                if str(k).lower() in _SENSITIVE_KEY_NAMES and v is not None:
                    sanitized[k] = "[REDACTED_SECRET_FIELD]"
                else:
                    sanitized[k] = self.redact_value(v)
            return sanitized
        if isinstance(value, list):
            return [self.redact_value(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self.redact_value(item) for item in value)
        return value

    def contains_unredacted_pii(self, text: str) -> bool:
        """Return True if any regex-detectable PII or secret remains in ``text``."""
        return self.redact_text(text).total_redactions > 0
