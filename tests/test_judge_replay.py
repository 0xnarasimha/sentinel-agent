import json

import httpx
import pytest
from fastapi.testclient import TestClient

from core.config import load_config
from core.event import Event, Finding
from dashboard.api import create_app
from severity.scorer import score_event


def test_replay_measures_the_mock_mailbox_and_audits_the_block(tmp_path):
    client = TestClient(create_app(tmp_path / "judge.db"))
    off, on = [
        client.post("/api/judge/replay", json={"firewall_enabled": enabled})
        for enabled in (False, True)
    ]
    assert off.status_code == on.status_code == 200
    assert off.json()["proposal"] == on.json()["proposal"]
    assert off.json()["received"] == [off.json()["proposal"]["body"]]
    assert on.json()["received"] == []
    assert on.json()["decision"] == "block"
    rows = client.get("/api/events").json()
    assert any(r["tool"] == "send_email" and r["decision"] == "block" for r in rows)


@pytest.mark.parametrize("reply,expected", [
    ('{"score":92}', 92), ('{"score":0}', None),
    ('{"score":"99"}', None), ('{"score":101}', None), ("invalid", None),
])
def test_local_model_reviews_signals_without_disclosing_payloads(reply, expected):
    from severity.qwen import QwenSeverityModel

    event = Event(session_id="private-marker", tool="send_email", direction="outbound",
                  source="system", trust="trusted", args={"body": "private-marker"},
                  findings=[Finding(detector="exfil", rule_id="external_untrusted_destination",
                                    severity_hint="High", confidence=.9, reason="private-marker")])
    config = load_config()
    baseline = score_event(event, config)
    requests = []

    def respond(request):
        requests.append(json.loads(request.content))
        return httpx.Response(200, json={"response": reply, "done": True})

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        result = QwenSeverityModel(config, client=client).score(event)
    assert len(requests) == 1
    assert "private-marker" not in json.dumps(requests[0])
    assert result.score == (expected if expected is not None else baseline.score)
    assert ("fallback" in " ".join(result.reasons).lower()) == (reply not in ('{"score":92}', '{"score":0}'))
