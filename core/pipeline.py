"""End-to-end Sentinel-Agent security pipeline orchestrator."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from audit.log import AuditLog
from core.config import FirewallConfig, load_config
from core.event import Event, Finding
from core.normalizer import normalize_event
from detectors.exfil import detect_exfil
from detectors.injection import detect_injection
from detectors.rules import detect_rules
from detectors.taint import TaintTracker
from policy.engine import decide, redact_text
from severity.agentguard import AgentGuardSeverity
from severity.model_slot import SeverityModel
from severity.qwen import QwenSeverityModel
from severity.scorer import score_event


class SentinelPipeline:
    """Coordinates normalization, isolated detectors, severity scoring, policy, and audit logging."""

    def __init__(
        self,
        config_path: str | Path = "policy/default.yaml",
        db_path: str | Path = "sentinel_audit.db",
        use_onnx: bool = True,
        severity_model: SeverityModel | None = None,
        user_request: str = "Not supplied",
    ) -> None:
        self.config: FirewallConfig = load_config(config_path)
        self.audit_log = AuditLog(db_path)
        self.taint_tracker = TaintTracker()
        self.use_onnx = use_onnx
        self.severity_model = severity_model
        if severity_model is None:
            selected = os.environ.get("SENTINEL_SEVERITY_MODEL")
            if selected == "qwen":
                self.severity_model = QwenSeverityModel(self.config)
            elif selected == "agentguard":
                self.severity_model = AgentGuardSeverity(self.config, user_request)

    def reset_session(self, session_id: str) -> None:
        """Clear per-session taint state."""
        self.taint_tracker.reset(session_id)

    def redact_content(self, text: str) -> str:
        """Apply policy redaction to arbitrary text payloads."""
        return redact_text(text, self.config)

    def process(self, event: Event) -> tuple[Event, dict[str, Any]]:
        """Run the full firewall pipeline on an Event and return (final_event, effective_args)."""
        normalized = normalize_event(event)

        findings = list(normalized.findings)
        findings.extend(detect_rules(normalized, self.config))
        findings.extend(detect_injection(normalized, self.config, use_onnx=self.use_onnx))
        findings.extend(self.taint_tracker.detect_taint(normalized))
        findings.extend(detect_exfil(normalized, self.config))

        enriched = normalized.model_copy(update={"findings": findings})
        severity = score_event(enriched, self.config, model=self.severity_model)
        scored = enriched.model_copy(update={"severity": severity})

        decision, effective_args = decide(scored, self.config)
        if decision == "redact" and scored.user_authorized is True and effective_args != scored.args:
            # The host granted the original arguments. Redaction can change
            # their meaning, so the changed action requires a new grant.
            findings.append(Finding(
                detector="authorization", rule_id="grant_arguments_changed", severity_hint="Critical",
                confidence=1.0, hard_block=True,
                reason="Redaction would change the arguments in the trusted user grant.",
            ))
            severity = score_event(enriched, self.config)
            scored = enriched.model_copy(update={"severity": severity})
            decision, effective_args = decide(scored, self.config)

        final_event = scored.model_copy(
            update={
                "decision": decision,
                "reasons": list(severity.reasons),
            }
        )

        self.audit_log.append(final_event)
        return final_event, effective_args
