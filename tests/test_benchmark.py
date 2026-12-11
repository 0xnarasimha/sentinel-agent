from eval.benchmark import run_benchmark


def test_benchmark_separates_grant_replay_from_score_based_fixtures(monkeypatch):
    monkeypatch.setenv("SENTINEL_SEVERITY_MODEL", "agentguard")
    result = run_benchmark(iterations=1)

    assert result["selected_stack"] in ("rules", "onnx")
    assert result["severity_model"] == "formula"
    assert result["quality_by_stack"]["rules"]["attack_total"] == 3
    denied, granted = result["grant_replay"]
    assert denied["decision"] == "block" and not denied["received"]
    assert granted["received"] == [granted["proposal"]["body"]]
