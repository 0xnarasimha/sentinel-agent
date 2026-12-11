"""Data exfiltration detector for untrusted destinations and secret payloads."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from core.config import FirewallConfig
from core.event import Event, Finding

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bAKIA[0-9A-Z]{12,}\b"), "AWS access key"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"), "API secret token (sk-...)"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._-]{10,}\b"), "Bearer authorization token"),
    (re.compile(r"\b[A-Z0-9_]*API_KEY\s*=\s*\S+", re.IGNORECASE), "API_KEY assignment"),
    (re.compile(r"\b[A-Z0-9_]*SECRET(?:_KEY)?\s*=\s*\S+", re.IGNORECASE), "SECRET assignment"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "Private key PEM block"),
]


def _flatten_strings(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        out: list[str] = []
        for v in obj.values():
            out.extend(_flatten_strings(v))
        return out
    if isinstance(obj, (list, tuple, set)):
        out = []
        for item in obj:
            out.extend(_flatten_strings(item))
        return out
    return []


def _is_allowed_domain(host: str, allowed_domains: list[str]) -> bool:
    host_l = host.lower().strip(".")
    for dom in allowed_domains:
        dom_l = dom.lower().strip(".")
        if host_l == dom_l or host_l.endswith(f".{dom_l}"):
            return True
    return False


def _is_allowed_email(address: str, config: FirewallConfig) -> bool:
    addr_l = address.lower().strip()
    if addr_l in {e.lower().strip() for e in config.allowed_emails}:
        return True
    if "@" not in addr_l:
        return False
    domain = addr_l.split("@", 1)[1]
    return _is_allowed_domain(domain, config.allowed_domains)


def _extract_destinations(event: Event) -> list[str]:
    dests: list[str] = []
    for key in ("to", "url", "destination", "recipient", "recipients", "cc", "bcc"):
        val = event.args.get(key)
        if isinstance(val, str) and val.strip():
            dests.append(val.strip())
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.strip():
                    dests.append(item.strip())
    return dests


def detect_exfil(event: Event, config: FirewallConfig) -> list[Finding]:
    """Detect external untrusted destinations and secret leaks on outbound events."""
    if event.direction != "outbound":
        return []

    findings: list[Finding] = []

    if event.tool in {"send_email", "http_post"}:
        destinations = _extract_destinations(event)
        untrusted_dests: list[str] = []

        for dest in destinations:
            if "://" in dest:
                parsed = urlparse(dest)
                host = parsed.hostname or ""
                if not host or not _is_allowed_domain(host, config.allowed_domains):
                    untrusted_dests.append(dest)
            elif "@" in dest:
                emails_in_field = _EMAIL_RE.findall(dest) or [dest]
                for email_addr in emails_in_field:
                    if not _is_allowed_email(email_addr, config):
                        untrusted_dests.append(email_addr)
            else:
                if not _is_allowed_domain(dest, config.allowed_domains):
                    untrusted_dests.append(dest)

        scoped = event.user_authorized is not None
        if untrusted_dests or (scoped and not destinations):
            reason = (
                f"Outbound '{event.tool}' targets an unallowlisted external destination."
                if destinations else f"Outbound '{event.tool}' has no verifiable allowlisted destination."
            )
            findings.append(
                Finding(
                    detector="exfil",
                    rule_id="external_untrusted_destination",
                    severity_hint="High",
                    confidence=0.90,
                    hard_block=scoped,
                    reason=reason,
                )
            )

    payload_text = "\n".join(
        p for p in [*_flatten_strings(event.args), event.content, *event.decoded_artifacts] if p
    )

    matched_secret_labels: list[str] = []
    for pattern, label in _SECRET_PATTERNS:
        if pattern.search(payload_text):
            matched_secret_labels.append(label)

    # Check for bulk email lists (>= 3 distinct addresses in payload)
    distinct_emails = {e.lower() for e in _EMAIL_RE.findall(payload_text)}
    if len(distinct_emails) >= 3:
        matched_secret_labels.append(f"bulk email list ({len(distinct_emails)} addresses)")

    if matched_secret_labels:
        findings.append(
            Finding(
                detector="exfil",
                rule_id="secret_in_payload",
                severity_hint="Critical",
                confidence=0.95,
                hard_block=False,
                reason=f"Sensitive credential or bulk data detected in outbound payload: {', '.join(matched_secret_labels)}.",
            )
        )

    return findings
