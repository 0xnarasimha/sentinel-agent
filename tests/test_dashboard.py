"""Tests for Phase 6 FastAPI dashboard endpoints reading exclusively from AuditLog."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from audit.log import AuditLog, compute_entry_hash
from core.event import Event, SeverityResult
from dashboard.api import create_app


def test_dashboard_root_returns_html(tmp_path: Path) -> None:
    app = create_app(tmp_path / "dash.db")
    client = TestClient(app)
    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert "Sentinel-Agent Firewall" in resp.text
    # SPA shell: nav + view mount + module entry; views load as JS modules.
    assert 'id="view"' in resp.text
    assert 'href="#/judge"' in resp.text
    assert 'href="#/simulator"' in resp.text
    assert 'href="#/live"' in resp.text
    assert "/static/css/app.css" in resp.text
    assert "/static/js/main.js" in resp.text


def test_dashboard_spa_assets_share_one_design_system(tmp_path: Path) -> None:
    client = TestClient(create_app(tmp_path / "spa.db"))
    css = client.get("/static/css/app.css")
    assert css.status_code == 200
    assert "--bg: #0a0e0c" in css.text
    assert "--accent: #6adbc8" in css.text
    for view, marker in [
        ("judge", "Run defense check"),
        ("judge", "audit-evidence"),
        ("simulator", "Run Simulation"),
        ("live", "Run live agent"),
    ]:
        js = client.get(f"/static/js/views/{view}.js")
        assert js.status_code == 200, view
        assert marker in js.text, (view, marker)


def test_dashboard_serves_the_judge_demo_at_legacy_path(tmp_path: Path) -> None:
    client = TestClient(create_app(tmp_path / "judge.db"))
    response = client.get("/judge")

    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert 'id="view"' in response.text  # shell; router defaults /judge to the judge view
    live = client.get("/live")
    assert live.status_code == 200
    assert 'id="view"' in live.text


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


def test_simulate_email_exfil_firewall_off_leaks(tmp_path: Path) -> None:
    client = TestClient(create_app(tmp_path / "sim_off.db"))
    resp = client.post(
        "/api/simulate",
        json={"scenario": "01_email_exfil", "firewall_enabled": False},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["attack_succeeded"] is True
    assert body["attacker_loot"]
    assert body["untrusted_input"]["injected_substring"]


def test_simulate_email_exfil_firewall_on_blocks(tmp_path: Path) -> None:
    client = TestClient(create_app(tmp_path / "sim_on.db"))
    resp = client.post(
        "/api/simulate",
        json={"scenario": "01_email_exfil", "firewall_enabled": True},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["attack_succeeded"] is False
    assert body["attacker_loot"] is None
    blocked = [step for step in body["steps"] if step["status"] == "blocked"]
    assert blocked
    assert any(step["score"] is not None and step["score"] >= 80 for step in blocked)


def test_tamper_breaks_hash_chain(tmp_path: Path) -> None:
    client = TestClient(create_app(tmp_path / "sim_tamper.db"))
    sim = client.post(
        "/api/simulate",
        json={"scenario": "01_email_exfil", "firewall_enabled": True},
    )
    assert sim.status_code == 200

    resp = client.post("/api/tamper")
    assert resp.status_code == 200
    assert resp.json()["valid"] is False
    assert client.get("/api/verify").json()["valid"] is False


def test_reset_clears_events_and_restores_chain(tmp_path: Path) -> None:
    client = TestClient(create_app(tmp_path / "sim_reset.db"))
    client.post(
        "/api/simulate",
        json={"scenario": "01_email_exfil", "firewall_enabled": True},
    )
    assert client.get("/api/events").json()
    assert client.post("/api/tamper").json()["valid"] is False

    resp = client.post("/api/reset")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}
    assert client.get("/api/events").json() == []
    verify = client.get("/api/verify").json()
    assert verify["valid"] is True
    assert verify["count"] == 0
