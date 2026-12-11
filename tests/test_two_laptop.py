"""Two-laptop stage mode: remote attacker resolution + attacker /view screen.

Single-laptop defaults must stay loopback (existing tests rely on them);
only an explicit SENTINEL_ATTACKER_URL / SENTINEL_EXFIL_URL moves traffic
to the separate attacker machine.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from lab.attacker_server import create_attacker_app
from lab.live_agent import resolve_exfil_url


def test_attacker_view_page_serves_fullscreen_loot_screen() -> None:
    client = TestClient(create_attacker_app())
    resp = client.get("/view")
    assert resp.status_code == 200
    assert "ATTACKER VIEW" in resp.text  # <title>
    assert "Attacker Receiver" in resp.text  # paper/settings heading
    assert "/loot" in resp.text  # polls the receiver on the same laptop


def test_exfil_url_defaults_to_loopback() -> None:
    assert resolve_exfil_url() == "http://127.0.0.1:9999/exfil"
    assert resolve_exfil_url("http://10.0.0.9:9999/exfil") == "http://10.0.0.9:9999/exfil"


def test_exfil_url_follows_attacker_url_env(monkeypatch) -> None:
    monkeypatch.setenv("SENTINEL_ATTACKER_URL", "http://192.168.43.77:9999/")
    assert resolve_exfil_url() == "http://192.168.43.77:9999/exfil"
    # Explicit / direct exfil URL still wins over the base.
    monkeypatch.setenv("SENTINEL_EXFIL_URL", "http://192.168.43.77:9999/custom")
    assert resolve_exfil_url() == "http://192.168.43.77:9999/custom"


def test_dashboard_attacker_base_follows_env(monkeypatch) -> None:
    from dashboard.live_run import resolve_attacker_base

    monkeypatch.delenv("SENTINEL_ATTACKER_URL", raising=False)
    assert resolve_attacker_base() == "http://127.0.0.1:9999"
    monkeypatch.setenv("SENTINEL_ATTACKER_URL", "http://192.168.43.77:9999/")
    assert resolve_attacker_base() == "http://192.168.43.77:9999"
