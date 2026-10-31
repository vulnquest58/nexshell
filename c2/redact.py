#!/usr/bin/env python3
"""
NexShell v3 — Response Redaction  (c2/redact.py)

Every operator-facing response passes through :func:`redact` before it leaves
the API. Agents are untrusted input: anything they report can end up in a
dashboard, a graph node, a report, or a log line, so sensitive keys are
recursively masked and the depth/breadth of untrusted structures is bounded.
"""

from typing import Any

SENSITIVE_KEYS = (
    'secret', 'password', 'passwd', 'token', 'api_key', 'apikey',
    'private_key', 'hash', 'cookie', 'credential', 'agent_key',
)

REDACTED = '[redacted]'

#: Hard caps so a malicious agent cannot exhaust memory or flatten a response.
MAX_DEPTH = 4
MAX_ITEMS = 80
MAX_KEY_LEN = 120


def is_sensitive(key: Any) -> bool:
    """True when a dict key looks like it carries a secret."""
    lowered = str(key).lower()
    return any(marker in lowered for marker in SENSITIVE_KEYS)


def redact(value: Any, depth: int = 0) -> Any:
    """Recursively mask sensitive dict keys and bound untrusted structures."""
    if depth > MAX_DEPTH:
        return '[truncated]'
    if isinstance(value, dict):
        return {
            str(key)[:MAX_KEY_LEN]: (
                REDACTED if is_sensitive(key) else redact(item, depth + 1)
            )
            for key, item in list(value.items())[:MAX_ITEMS]
        }
    if isinstance(value, (list, tuple, set)):
        return [redact(item, depth + 1) for item in list(value)[:MAX_ITEMS]]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def public_metadata(metadata: Any) -> dict:
    """Return agent metadata safe to serialise to an operator client."""
    redacted = redact(metadata or {})
    return redacted if isinstance(redacted, dict) else {}
