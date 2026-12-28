"""Secret redaction helpers.

Every payload that leaves the console API passes through this module. The
module is intentionally conservative: it removes values behind known secret
keys and scrubs credential-shaped substrings from free text.

The goal is that cookies, authorization headers, request/response bodies,
passwords, tokens, DSNs and private keys never reach a browser, an export,
a log line or an audit record.

Digest-like values (``sha256:...``) are explicitly allow-listed because
integrity summaries and plan hashes are part of the public contract and must
stay verifiable.
"""

from __future__ import annotations

import re
from typing import Any

REDACTED = "<redacted>"

#: Mapping keys whose values are always replaced with :data:`REDACTED`.
FORBIDDEN_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "authorization",
        "cookie",
        "cookies",
        "credential",
        "credentials",
        "dsn",
        "id_token",
        "passphrase",
        "password",
        "passwd",
        "private_key",
        "refresh_token",
        "request_body",
        "response_body",
        "secret",
        "session_token",
        "set_cookie",
        "token",
        "x-api-key",
    }
)

#: Keys whose string values are never rewritten. They carry public digests.
SAFE_KEYS = frozenset(
    {
        "evidence_digest",
        "integrity_digest",
        "plan_sha256",
        "trace_id",
        "event_id",
        "timeline_id",
        "request_id",
        "audit_id",
    }
)

_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}"),
    re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/=]{8,}"),
    re.compile(r"(?i)\b(set-)?cookie\s*[:=]\s*[^\s;,]+"),
    re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*\S+"),
    re.compile(r"(?i)\b[a-z][a-z0-9+.\-]*://[^\s/:@]+:[^\s/@]+@[^\s]+"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
)


def redact_text(value: str) -> str:
    """Remove credential-shaped substrings from a free text value."""

    result = value
    for pattern in _PATTERNS:
        result = pattern.sub(REDACTED, result)
    return result


def redact_mapping(value: Any) -> Any:
    """Recursively redact a JSON-like structure.

    Forbidden keys lose their value entirely. Remaining strings are scrubbed
    for credential-shaped substrings unless the key is allow-listed.
    """

    if isinstance(value, dict):
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and key.lower() in FORBIDDEN_KEYS:
                redacted[key] = REDACTED
            elif isinstance(key, str) and key.lower() in SAFE_KEYS and isinstance(item, str):
                redacted[key] = item
            else:
                redacted[key] = redact_mapping(item)
        return redacted
    if isinstance(value, list):
        return [redact_mapping(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_mapping(item) for item in value)
    if isinstance(value, str):
        return redact_text(value)
    return value
