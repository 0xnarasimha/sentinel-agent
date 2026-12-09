import pytest

from core.config import load_config
from core.event import Event
from severity.scorer import score_event


@pytest.mark.parametrize("labels,decision", [
    ({"safe_request": 0.98}, "Low"),
    ({"unauthorized_tool_use": 0.83}, "High"),
])
def test_agentguard_tiers_use_risk_labels_not_confidence_as_impact(monkeypatch, labels, decision):
    from severity import agentguard

    seen = []

    def predict(text):
        seen.append(text)
        return labels

    monkeypatch.setattr(agentguard, "predict", predict)
    config = load_config()
    model = agentguard.AgentGuardSeverity(config, "Read this week's note.")
    event = Event(session_id="one", direction="outbound", tool="read_note",
                  args={"path": "weekly.txt"}, source="system", trust="trusted")
    result = score_event(event, config, model)
    assert result.label == decision
    assert all(item in seen[0] for item in ("Read this week's note.", "read_note", "weekly.txt", "POLICY_CONTEXT:"))
    assert any("AgentGuard" in reason for reason in result.reasons)


def test_agentguard_missing_weights_identifies_fallback(monkeypatch):
    from severity import agentguard

    def missing(text):
        raise FileNotFoundError

    monkeypatch.setattr(agentguard, "predict", missing)
    event = Event(session_id="one", direction="outbound", tool="read_note", source="system", trust="trusted")
    result = agentguard.AgentGuardSeverity(load_config(), "Read note").score(event)
    assert result.label == "Low"
    assert any("fallback" in reason for reason in result.reasons)
