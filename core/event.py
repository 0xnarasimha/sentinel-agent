"""Core event and finding Pydantic models for Sentinel-Agent."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal, Optional
from uuid import uuid4

from pydantic import BaseModel, Field


class Finding(BaseModel):
    """Represents a single security finding produced by an isolated detector."""

    detector: str
    rule_id: str
    severity_hint: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    hard_block: bool = False
    reason: str


class SeverityResult(BaseModel):
    """Bounded risk score, severity tier label, and plain-English explanations."""

    score: int = Field(..., ge=0, le=100)
    label: Literal["Low", "Medium", "High", "Critical"]
    reasons: list[str] = Field(default_factory=list)


class Event(BaseModel):
    """Canonical representation of an inbound or outbound agent tool event."""

    id: str = Field(default_factory=lambda: str(uuid4()))
    session_id: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    direction: Literal["outbound", "inbound"]
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    content: str = ""
    source: Literal["user", "email", "web", "file", "shell", "system"]
    trust: Literal["trusted", "untrusted"]
    user_authorized: bool | None = None
    kind: Literal["decision", "result", "execution_error", "approval"] = "decision"
    related_event_id: str | None = None
    actor: str | None = None
    resolution: Literal["approved", "denied"] | None = None
    enforced: bool | None = None
    normalized_text: str = ""
    decoded_artifacts: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    severity: Optional[SeverityResult] = None
    decision: Optional[Literal["allow", "redact", "approve", "block"]] = None
    reasons: list[str] = Field(default_factory=list)
