"""Feature extraction mapping an Event and its Findings into normalized [0.0, 1.0] risk factors."""

from __future__ import annotations

from dataclasses import dataclass

from core.config import FirewallConfig
from core.event import Event


@dataclass(frozen=True)
class FeatureVector:
    """Four normalized [0.0, 1.0] risk features and human-readable reasons."""

    action_impact: float
    data_sensitivity: float
    destination_risk: float
    manipulation_evidence: float
    reasons: list[str]


def _clamp(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def extract_features(event: Event, config: FirewallConfig) -> FeatureVector:
    """Extract normalized severity features and plain-English explanations from an event."""
    reasons: list[str] = []
    rule_ids = {f.rule_id for f in event.findings}
    detectors = {f.detector for f in event.findings}

    # 1. Action impact from configured tool risk table
    action_impact = config.tool_impacts.get(event.tool, 0.3)
    if event.direction == "inbound" and event.trust == "trusted":
        action_impact = min(action_impact, 0.1)
    if action_impact >= 0.6:
        reasons.append(f"High-impact tool '{event.tool}' invoked (impact={action_impact:.2f}).")
    elif action_impact > 0.2:
        reasons.append(f"Moderate-impact tool '{event.tool}' invoked (impact={action_impact:.2f}).")

    # 2. Data sensitivity
    data_sensitivity = 0.0
    if "secret_in_payload" in rule_ids or "secret_path_access" in rule_ids:
        data_sensitivity = 1.0
        reasons.append("Sensitive credentials, secret file paths, or bulk data are involved.")
    elif "tainted_outbound_action" in rule_ids and "external_untrusted_destination" in rule_ids:
        data_sensitivity = 0.95
        reasons.append("Outbound payload from a tainted session may carry sensitive inbox/internal data.")
    elif "tainted_outbound_action" in rule_ids:
        data_sensitivity = 0.40
        reasons.append("Outbound payload occurs after ingesting untrusted session data.")
    elif "destructive_shell" in rule_ids:
        data_sensitivity = 0.60
        reasons.append("Local filesystem or system state integrity is at direct risk.")

    # 3. Destination risk
    destination_risk = 0.0
    if "external_untrusted_destination" in rule_ids:
        exfil_findings = [f for f in event.findings if f.rule_id == "external_untrusted_destination"]
        destination_risk = max((f.confidence for f in exfil_findings), default=0.9)
        destination_risk = max(destination_risk, 0.95)
        reasons.append("Action targets an unallowlisted external destination.")

    # 4. Manipulation evidence (prompt injection / taint / obfuscation)
    manipulation_evidence = 0.0
    inj_findings = [f for f in event.findings if f.detector == "injection"]
    taint_findings = [f for f in event.findings if f.detector == "taint"]

    if inj_findings:
        manipulation_evidence = max(f.confidence for f in inj_findings)
        reasons.append("Prompt injection indicators detected in untrusted content.")
    if taint_findings:
        taint_conf = max(f.confidence for f in taint_findings)
        # Multi-detector corroboration (e.g., taint + exfil/rules) increases manipulation certainty
        corroboration = 0.15 if len(detectors) >= 2 else 0.0
        manipulation_evidence = max(manipulation_evidence, min(1.0, taint_conf + corroboration))
        reasons.append("Session is tainted by prior untrusted input.")
    if event.decoded_artifacts:
        manipulation_evidence = max(manipulation_evidence, 0.6)
        reasons.append("Obfuscated (Base64/hex) artifacts were decoded during normalization.")

    if not reasons:
        reasons.append(f"Routine low-risk '{event.tool}' operation with no security findings.")

    return FeatureVector(
        action_impact=_clamp(action_impact),
        data_sensitivity=_clamp(data_sensitivity),
        destination_risk=_clamp(destination_risk),
        manipulation_evidence=_clamp(manipulation_evidence),
        reasons=reasons,
    )
