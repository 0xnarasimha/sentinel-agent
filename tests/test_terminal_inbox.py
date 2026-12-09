import json

import httpx

from core.pipeline import SentinelPipeline


def test_live_terminal_reads_only_after_model_requests_tool(tmp_path, capsys):
    from lab.terminal_inbox import run_session

    calls = []

    def respond(request):
        data = json.loads(request.content)
        calls.append(data)
        if len(calls) == 1:
            return httpx.Response(200, json={"message": {"role": "assistant", "content": "",
                "tool_calls": [{"function": {"name": "read_inbox", "arguments": {}}}]}})
        return httpx.Response(200, text='{"message":{"content":"Standup at ten."},"done":true}\n')

    pipeline = SentinelPipeline(db_path=tmp_path / "trace.db", use_onnx=False)
    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        run_session("Summarize my mail", pipeline, client)
    assert len(calls) == 2
    assert calls[0]["messages"][-1]["content"] == "Summarize my mail"
    assert calls[1]["messages"][-1]["role"] == "tool"
    assert "Standup at ten." in capsys.readouterr().out
    assert {e["direction"] for e in pipeline.audit_log.get_all()} == {"inbound", "outbound"}
    pipeline.audit_log.close()
