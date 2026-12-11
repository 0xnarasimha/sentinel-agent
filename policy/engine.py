"""Policy decision engine mapping severity scores to actions and payload redaction."""

from __future__ import annotations

import copy
import re
from typing import Any

from core.config import FirewallConfig
from core.event import Event

_SECRET_VALUE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bAKIA[0-9A-Z]{12,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"(?<=\bBearer\s)[A-Za-z0-9._-]{10,}"),
    re.compile(r"([A-Z0-9_]*(?:API_KEY|SECRET(?:_KEY)?|TOKEN|PASSWORD)\s*=\s*)\S+", re.IGNORECASE),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
]

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def redact_text(text: str, config: FirewallConfig) -> str:
    """Replace secrets, API keys, and non-allowlisted email addresses with [REDACTED]."""
    sanitized = text
    for idx, pattern in enumerate(_SECRET_VALUE_PATTERNS):
        if idx == 3:
            sanitized = pattern.sub(r"\1[REDACTED]", sanitized)
        else:
            sanitized = pattern.sub("[REDACTED]", sanitized)

    allowed_emails = {e.lower().strip() for e in config.allowed_emails}
    allowed_domains = {d.lower().strip(".") for d in config.allowed_domains}

    def _replace_email(match: re.Match[str]) -> str:
        addr = match.group(0)
        addr_l = addr.lower()
        if addr_l in allowed_emails:
            return addr
        domain = addr_l.split("@", 1)[1]
        if any(domain == d or domain.endswith(f".{d}") for d in allowed_domains):
            return addr
        return "[REDACTED]"

    return _EMAIL_RE.sub(_replace_email, sanitized)


def _redact_obj(obj: Any, config: FirewallConfig) -> Any:
    if isinstance(obj, str):
        return redact_text(obj, config)
    if isinstance(obj, dict):
        return {k: _redact_obj(v, config) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_obj(item, config) for item in obj]
    if isinstance(obj, tuple):
        return tuple(_redact_obj(item, config) for item in obj)
    return copy.deepcopy(obj)


def decide(event: Event, config: FirewallConfig) -> tuple[str, dict[str, Any]]:
    """Map an Event's severity score to a policy decision and sanitized args copy."""
    if any(finding.hard_block for finding in event.findings):
        return "block", {}
    if event.severity is None:
        raise ValueError("Event must have severity scored before policy decision.")

    score = event.severity.score
    t = config.thresholds

    if score <= t.allow_max:
        decision = "allow"
    elif score <= t.redact_max:
        decision = "redact"
    elif score <= t.approve_max:
        decision = "approve"
    else:
        decision = "block"

    if decision == "redact":
        sanitized_args = _redact_obj(event.args, config)
        return decision, sanitized_args

    return decision, copy.deepcopy(event.args)
