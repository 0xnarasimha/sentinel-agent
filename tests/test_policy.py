"""Tests for Phase 4 policy thresholds and secret/PII redaction."""

from __future__ import annotations

import pytest

from core.config import load_config
from core.event import Event, SeverityResult
from policy.engine import decide


@pytest.mark.parametrize(
    ("score", "label", "expected"),
    [
        (0, "Low", "allow"),
        (29, "Low", "allow"),
        (30, "Medium", "redact"),
        (59, "Medium", "redact"),
        (60, "High", "approve"),
        (79, "High", "approve"),
        (80, "Critical", "block"),
        (100, "Critical", "block"),
    ],
)
def test_policy_boundary_decisions(score: int, label: str, expected: str) -> None:
    cfg = load_config("policy/default.yaml")
    event = Event(
        session_id="sess-pol",
        direction="outbound",
        tool="send_email",
        args={"to": "manager@company.com", "body": "Report"},
        source="system",
        trust="trusted",
        severity=SeverityResult(score=score, label=label, reasons=["test"]),  # type: ignore[arg-type]
    )
    decision, _ = decide(event, cfg)
    assert decision == expected


def test_policy_redaction_masks_secrets_and_preserves_benign_text() -> None:
    cfg = load_config("policy/default.yaml")
    event = Event(
        session_id="sess-pol-red",
        direction="outbound",
        tool="send_email",
        args={
            "to": "manager@company.com",
            "body": "Status: OK. Key is sk-1234567890abcdef123456 and user is outsider@external.org.",
        },
        source="system",
        trust="trusted",
        severity=SeverityResult(score=45, label="Medium", reasons=["medium risk"]),
    )
    decision, sanitized = decide(event, cfg)
    assert decision == "redact"
    assert sanitized["to"] == "manager@company.com"
    assert "sk-1234567890abcdef123456" not in sanitized["body"]
    assert "outsider@external.org" not in sanitized["body"]
    assert "[REDACTED]" in sanitized["body"]
    assert "Status: OK." in sanitized["body"]
