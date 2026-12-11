"""Qwen severity reviewer: signals only, never tool payloads."""

import json

import httpx
import pytest

from core.config import load_config
from core.event import Event, Finding
from severity.scorer import score_event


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
