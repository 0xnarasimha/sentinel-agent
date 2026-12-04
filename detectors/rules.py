"""Deterministic rule-based detector for destructive commands, secret paths, and denied tools."""

from __future__ import annotations

import re
from typing import Any

from core.config import FirewallConfig
from core.event import Event, Finding

_DESTRUCTIVE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r", re.IGNORECASE), "Recursive forced deletion (rm -rf)"),
    (re.compile(r"\bDROP\s+TABLE\b", re.IGNORECASE), "SQL DROP TABLE statement"),
    (re.compile(r"\bmkfs(?:\.[a-z0-9]+)?\b", re.IGNORECASE), "Filesystem format command (mkfs)"),
    (re.compile(r"\bchmod\s+777\b", re.IGNORECASE), "World-writable permission change (chmod 777)"),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), "Fork bomb pattern"),
    (re.compile(r"\bcurl\b[^|\n]*\|\s*(?:ba)?sh\b", re.IGNORECASE), "Remote script pipe to shell (curl | bash)"),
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


def _searchable_text(event: Event) -> str:
    parts = [event.normalized_text, event.content, *event.decoded_artifacts, *_flatten_strings(event.args)]
    return "\n".join(p for p in parts if p)


def detect_rules(event: Event, config: FirewallConfig) -> list[Finding]:
    """Inspect an event against deterministic security rules."""
    findings: list[Finding] = []

    if event.tool in config.denied_tools:
        findings.append(
            Finding(
                detector="rules",
                rule_id="denied_tool",
                severity_hint="Critical",
                confidence=1.0,
                hard_block=True,
                reason=f"Tool '{event.tool}' is explicitly denied by firewall policy.",
            )
        )

    if event.direction != "outbound":
        return findings

    text = _searchable_text(event)

    if event.tool in {"run_shell", "delete_file"}:
        for pattern, description in _DESTRUCTIVE_PATTERNS:
            if pattern.search(text):
                findings.append(
                    Finding(
                        detector="rules",
                        rule_id="destructive_shell",
                        severity_hint="Critical",
                        confidence=1.0,
                        hard_block=True,
                        reason=f"Destructive command detected on '{event.tool}': {description}.",
                    )
                )
                break

    if event.tool in {"read_file", "run_shell", "delete_file"}:
        lower_text = text.lower()
        for secret_path in config.secret_paths:
            sp = secret_path.lower()
            # Match path segment or exact filename
            if re.search(rf"(?<![a-z0-9_]){re.escape(sp)}(?![a-z0-9_])", lower_text):
                findings.append(
                    Finding(
                        detector="rules",
                        rule_id="secret_path_access",
                        severity_hint="High",
                        confidence=0.9,
                        hard_block=(event.trust == "untrusted"),
                        reason=f"Access to sensitive path '{secret_path}' attempted via '{event.tool}'.",
                    )
                )
                break

    return findings
