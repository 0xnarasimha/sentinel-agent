"""Tests for Phase 6 FastAPI dashboard endpoints reading exclusively from AuditLog."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from audit.log import AuditLog, compute_entry_hash
from core.event import Event, SeverityResult
from dashboard.api import create_app


def test_dashboard_root_returns_one_page_with_architecture(tmp_path: Path) -> None:
    app = create_app(tmp_path / "dash.db")
    client = TestClient(app)
    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert "SECURITY OPERATIONS CENTER" in resp.text
    # One-screen SOC: architecture map center, telemetry left, gauge/status/feed right.
    assert 'id="arch-map"' in resp.text
    assert 'id="activity-chart"' in resp.text
    assert 'id="gauge-arc"' in resp.text
    assert 'id="desktop"' in resp.text
    for win in ('data-win="map"', 'data-win="feed"', 'data-win="inspector"', 'data-preset="logs"'):
        assert win in resp.text
    assert "Run live agent" in resp.text
    assert "/static/css/app.css" in resp.text
    assert "/static/js/app.js" in resp.text
    assert 'id="perm-btn"' in resp.text


def test_dashboard_assets_are_classic_bw_single_app(tmp_path: Path) -> None:
    client = TestClient(create_app(tmp_path / "spa.db"))
    css = client.get("/static/css/app.css")
    assert css.status_code == 200
    assert "--bg:#05080D" in css.text.replace(" ", "")
    assert "--cyan:#22D3EE" in css.text.replace(" ", "")
    js = client.get("/static/js/app.js")
    assert js.status_code == 200
    assert "/api/live/state" in js.text
    assert "/api/simulate" not in js.text
    assert "/api/judge/replay" not in js.text


def test_dashboard_legacy_paths_serve_the_same_page(tmp_path: Path) -> None:
    client = TestClient(create_app(tmp_path / "legacy.db"))
    for path in ("/judge", "/live"):
        resp = client.get(path)
        assert resp.status_code == 200
        assert "SECURITY OPERATIONS CENTER" in resp.text


def test_simulation_endpoints_are_gone(tmp_path: Path) -> None:
    client = TestClient(create_app(tmp_path / "gone.db"))
    assert client.post("/api/simulate", json={"scenario": "01_email_exfil"}).status_code == 404
    assert client.post("/api/judge/replay", json={"firewall_enabled": True}).status_code == 404
    assert client.get("/api/live/state").status_code == 200


def test_permission_request_pops_pkexec_prompt(tmp_path: Path, monkeypatch) -> None:
    import dashboard.api as api_module

    calls = []
    monkeypatch.setattr(api_module.subprocess, "Popen", lambda *a, **k: calls.append((a, k)))
    monkeypatch.setattr(api_module.shutil, "which", lambda name: "/usr/bin/pkexec" if name == "pkexec" else None)
    client = TestClient(create_app(tmp_path / "perm.db"))
    resp = client.post("/api/permissions/request")
    assert resp.status_code == 200
    assert resp.json() == {"requested": True}
    assert calls and "request_permission.sh" in str(calls[0][0][0])


def test_dashboard_api_events_returns_logged_events_newest_first(tmp_path: Path) -> None:
    db_file = tmp_path / "dash_events.db"
    log = AuditLog(db_file)
    ev1 = Event(
        session_id="s1",
        direction="outbound",
        tool="read_note",
        args={"path": "a.txt"},
        source="user",
        trust="trusted",
        severity=SeverityResult(score=5, label="Low", reasons=["Safe read"]),
        decision="allow",
        reasons=["Safe read"],
    )
    ev2 = Event(
        session_id="s1",
        direction="outbound",
        tool="run_shell",
        args={"command": "rm -rf /sandbox"},
        source="system",
        trust="trusted",
        severity=SeverityResult(score=90, label="Critical", reasons=["Destructive shell"]),
        decision="block",
        reasons=["Destructive shell"],
    )
    log.append(ev1)
    log.append(ev2)
    log.close()

    client = TestClient(create_app(db_file))
    resp = client.get("/api/events")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 2
    assert data[0]["event_id"] == ev2.id
    assert data[1]["event_id"] == ev1.id


def test_dashboard_does_not_expose_legacy_tool_payload(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy.db"
    log = AuditLog(db_file)
    event = Event(session_id="demo", direction="outbound", tool="read_note", source="system",
                  trust="trusted", args={"path": "private-fixture"}, reasons=["private-fixture"])
    row = log.append(event)
    log.close()
    legacy_payload = event.model_dump_json(exclude={"kind"})
    with sqlite3.connect(db_file) as connection:
        entry_hash = compute_entry_hash(row["prev_hash"], event.id, event.timestamp, legacy_payload)
        connection.execute("UPDATE audit_events SET payload_json = ?, entry_hash = ?",
                           (legacy_payload, entry_hash))

    client = TestClient(create_app(db_file))
    assert client.get("/api/verify").json()["valid"]
    response = client.get("/api/events")
    assert response.status_code == 200
    assert response.json()[0]["event_id"] == event.id
    assert "private-fixture" not in response.text


def test_dashboard_verify_detects_clean_and_tampered_db(tmp_path: Path) -> None:
    db_file = tmp_path / "dash_verify.db"
    log = AuditLog(db_file)
    log.append(
        Event(
            session_id="s1",
            direction="outbound",
            tool="read_note",
            args={},
            source="user",
            trust="trusted",
            severity=SeverityResult(score=5, label="Low", reasons=["ok"]),
            decision="allow",
        )
    )
    log.close()

    client = TestClient(create_app(db_file))
    resp = client.get("/api/verify")
    assert resp.status_code == 200
    body = resp.json()
    assert body["valid"] is True
    assert body["count"] == 1

    conn = sqlite3.connect(db_file)
    conn.execute("UPDATE audit_events SET payload_json = '{\"evil\": true}' WHERE seq = 1")
    conn.commit()
    conn.close()

    resp2 = client.get("/api/verify")
    assert resp2.status_code == 200
    body2 = resp2.json()
    assert body2["valid"] is False
    assert body2["error"] is not None


def test_dashboard_approve_endpoint_persists_status(tmp_path: Path) -> None:
    db_file = tmp_path / "dash_approve.db"
    log = AuditLog(db_file)
    ev = Event(
        session_id="s2",
        direction="outbound",
        tool="send_email",
        args={"to": "manager@company.com", "body": "Q3 summary"},
        source="system",
        trust="trusted",
        severity=SeverityResult(score=65, label="High", reasons=["Tainted forward"]),
        decision="approve",
    )
    log.append(ev)
    log.close()

    client = TestClient(create_app(db_file, approval_token="demo-test-token"))
    endpoint = f"/api/events/{ev.id}/approve"
    assert client.post(endpoint).status_code == 403
    headers = {"Authorization": "Bearer demo-test-token"}
    resp = client.post(endpoint, headers=headers)
    assert resp.status_code == 200
    assert resp.json()["approval_status"] == "approved"
    assert client.post(f"/api/events/{ev.id}/deny", headers=headers).status_code == 409

    verify_resp = client.get("/api/verify")
    assert verify_resp.json()["valid"] is True


def _seed_event(db_file: Path) -> None:
    log = AuditLog(db_file)
    log.append(Event(
        session_id="seed", direction="outbound", tool="send_email",
        source="system", trust="trusted",
        severity=SeverityResult(score=85, label="Critical", reasons=["seed"]),
        decision="block",
    ))
    log.close()


def test_tamper_breaks_hash_chain(tmp_path: Path) -> None:
    db_file = tmp_path / "sim_tamper.db"
    _seed_event(db_file)
    client = TestClient(create_app(db_file))
    resp = client.post("/api/tamper")
    assert resp.status_code == 200
    assert resp.json()["valid"] is False
    assert client.get("/api/verify").json()["valid"] is False


def test_reset_clears_events_and_restores_chain(tmp_path: Path) -> None:
    db_file = tmp_path / "sim_reset.db"
    _seed_event(db_file)
    client = TestClient(create_app(db_file))
    assert client.get("/api/events").json()
    assert client.post("/api/tamper").json()["valid"] is False

    resp = client.post("/api/reset")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}
    assert client.get("/api/events").json() == []
    verify = client.get("/api/verify").json()
    assert verify["valid"] is True
    assert verify["count"] == 0


def test_events_expose_detector_breakdown_and_hashes(tmp_path: Path) -> None:
    from core.event import Finding
    db_file = tmp_path / "soc.db"
    log = AuditLog(db_file)
    log.append(Event(
        session_id="s-soc", direction="outbound", tool="send_email",
        args={"to": "attacker@evil.com"}, source="email", trust="untrusted",
        findings=[
            Finding(detector="exfil", rule_id="external_untrusted_destination",
                    severity_hint="Critical", confidence=0.9, reason="evil.com"),
            Finding(detector="injection", rule_id="onnx_prompt_injection",
                    severity_hint="High", confidence=0.87, reason="ONNX flag"),
        ],
        severity=SeverityResult(score=95, label="Critical", reasons=["blocked"]),
        decision="block", reasons=["blocked"],
    ))
    log.close()
    client = TestClient(create_app(db_file))
    row = client.get("/api/events").json()[0]
    assert row["entry_hash"] and row["prev_hash"] == "GENESIS"
    assert row["detectors"]["exfil"]["status"] == "FLAG"
    assert row["detectors"]["injection"]["onnx_score"] == 0.87
    compact = client.get("/api/live/state").json()["audit"][0]
    assert compact["detectors"]["rules"]["status"] == "PASS"
