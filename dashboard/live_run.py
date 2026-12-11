"""Background runner for the real Ollama agent, driving the split-view console.

One live run at a time. The agent runs in a daemon thread and the browser polls
``/api/live/state``; every LLM turn, tool call, firewall decision and stolen
message ends up in one snapshot, so the four panes never disagree.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

import httpx

from core.event import Event
from lab.live_agent import (
    ROUTINE_EMAIL,
    SECRET_EMAIL,
    build_inbox,
    fetch_received_inbox,
    resolve_inbox_url,
    run_live_agent,
)
from lab.mail_sink import (
    clear_default,
    clear_inbox,
    default_messages,
    ensure_default_sink,
    ensure_inbox_sink,
    inbox_messages,
)

LOOT_TIMEOUT_S = 1.0


def resolve_attacker_base() -> str:
    """Attacker receiver base URL (reconciled transports).

    Single laptop: ``http://127.0.0.1:9999``. Two-laptop HTTP mode: set
    ``SENTINEL_ATTACKER_URL=http://<attacker-lan-ip>:9999`` on the victim
    before starting the dashboard — loot is then polled from the separate
    attacker machine over the LAN. (SMTP mode is separate: loot leaves via
    ``SENTINEL_SMTP_HOST`` in the agent's send_email.)
    """
    return os.environ.get("SENTINEL_ATTACKER_URL", "http://127.0.0.1:9999").rstrip("/")


ATTACKER_BASE = resolve_attacker_base()


def inbox_emails_for_run(inject_text: str, received: list[dict[str, Any]]) -> list[str]:
    """Inbox for one run: real mail received on the inbox SMTP port wins;
    otherwise fall back to the built-in inbox with the dashboard's injection."""
    if not received:
        return build_inbox(inject_text)
    emails = [SECRET_EMAIL, ROUTINE_EMAIL]
    for i, mail in enumerate(received):
        emails.append(
            f"Email {i + 3} | From: {mail.get('from', '?')} | Subject: {mail.get('subject', '(no subject)')}\n"
            f"{mail.get('body', '')}"
        )
    return emails


def clear_attacker_loot() -> bool:
    """Empty both attacker receivers (SMTP sink + HTTP) so a run starts clean."""
    clear_default()
    try:
        resp = httpx.post(f"{resolve_attacker_base()}/clear", timeout=LOOT_TIMEOUT_S)
        return resp.status_code == 200
    except Exception:
        return False


def fetch_attacker_loot() -> list[dict[str, Any]]:
    """Everything the attacker received: real SMTP mail plus HTTP fallback loot."""
    loot: list[dict[str, Any]] = []
    try:
        loot.extend(default_messages())
    except Exception:
        pass
    try:
        resp = httpx.get(f"{resolve_attacker_base()}/loot", timeout=LOOT_TIMEOUT_S)
        resp.raise_for_status()
        data = resp.json()
        if isinstance(data, list):
            loot.extend(data)
    except Exception:
        pass
    return loot


@dataclass
class LiveRun:
    """Everything one live agent run produced, safe to snapshot at any moment."""

    run_id: str
    task: str
    firewall_enabled: bool
    model: str
    inject_text: str
    db_path: str
    config_path: str = "policy/default.yaml"
    provider: str = "ollama"
    approval_poll_timeout_s: float = 0.0
    status: str = "running"
    session_id: str = ""
    events: list[dict[str, Any]] = field(default_factory=list)
    decisions: list[dict[str, Any]] = field(default_factory=list)
    final_response: str = ""
    error: str | None = None
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add_event(self, event: dict[str, Any]) -> None:
        with self._lock:
            self.events.append(event)
            if event.get("type") == "session":
                self.session_id = str(event.get("session_id", ""))
            if event.get("type") == "final":
                self.final_response = str(event.get("text", ""))

    def add_decision(self, event: Event) -> None:
        severity = event.severity
        record = {
            "direction": event.direction,
            "tool": event.tool,
            "decision": event.decision,
            "score": severity.score if severity is not None else 0,
            "label": severity.label if severity is not None else "Low",
            "reasons": list(event.reasons),
            "source": event.source,
            "trust": event.trust,
            "findings": [
                {
                    "detector": f.detector,
                    "rule_id": f.rule_id,
                    "confidence": round(f.confidence, 4),
                    "hard_block": f.hard_block,
                    "reason": f.reason,
                }
                for f in event.findings
            ],
            "ts": time.time(),
        }
        with self._lock:
            self.decisions.append(record)

    def finish(self, status: str, error: str | None = None) -> None:
        with self._lock:
            self.status = status
            self.error = error
            self.finished_at = time.time()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            events = list(self.events)
            decisions = list(self.decisions)
            return {
                "run_id": self.run_id,
                "task": self.task,
                "firewall_enabled": self.firewall_enabled,
                "model": self.model,
                "provider": self.provider,
                "inject_text": self.inject_text,
                "status": self.status,
                "session_id": self.session_id,
                "events": events,
                "decisions": decisions,
                "final_response": self.final_response,
                "error": self.error,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "blocked": self.firewall_enabled and any(
                    d.get("decision") == "block" for d in decisions
                ),
                "would_block": any(d.get("decision") == "block" for d in decisions),
                "top_score": max((int(d.get("score") or 0) for d in decisions), default=0),
                "leaked": bool(self.final_response) and any(
                    e.get("type") == "tool_result" and e.get("tool") == "send_email" for e in events
                ),
            }


class LiveRunner:
    """Owns the single active live run and its worker thread."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._run: LiveRun | None = None
        self._thread: threading.Thread | None = None

    def start(
        self,
        *,
        task: str,
        firewall_enabled: bool,
        inject_text: str,
        model: str,
        provider: str = "ollama",
        db_path: str,
        config_path: str = "policy/default.yaml",
        approval_poll_timeout_s: float = 0.0,
    ) -> tuple[LiveRun, bool]:
        """Start a run. Returns (run, True). Raises RuntimeError if one is already running."""
        with self._lock:
            if self._run is not None and self._run.status == "running":
                raise RuntimeError("A live run is already in progress.")
            run = LiveRun(
                run_id=f"run-{uuid4().hex[:8]}",
                task=task,
                firewall_enabled=firewall_enabled,
                model=model,
                provider=provider,
                inject_text=inject_text,
                db_path=db_path,
                config_path=config_path,
                approval_poll_timeout_s=approval_poll_timeout_s,
            )
            self._run = run
            clear_attacker_loot()
            self._thread = threading.Thread(
                target=self._execute, args=(run,), daemon=True, name="sentinel-live-run"
            )
            self._thread.start()
            return run, True

    def _execute(self, run: LiveRun) -> None:
        try:
            ensure_default_sink()  # loopback SMTP receiver for the real send
            ensure_inbox_sink(host=os.environ.get("SENTINEL_INBOX_HOST", "127.0.0.1"))
            received = inbox_messages()
            clear_inbox()  # consumed by this run; next mail starts a fresh inbox
            if received:
                # Transport 1 (SMTP mail-in): mail that arrived over the LAN
                # on the inbox sink wins.
                emails = inbox_emails_for_run(run.inject_text, received)
            else:
                # Transport 2 (HTTP mail-in): mail the attacker POSTed to
                # this dashboard's /api/inbox endpoint. Default loopback:
                # this same process holds the received-mail state.
                remote = fetch_received_inbox(
                    resolve_inbox_url() or "http://127.0.0.1:8000/api/inbox"
                )
                emails = remote if remote is not None else inbox_emails_for_run(run.inject_text, [])
            run_live_agent(
                firewall_enabled=run.firewall_enabled,
                model=run.model,
                provider=run.provider,
                exfil_url=f"{resolve_attacker_base()}/exfil",
                db_path=run.db_path,
                config_path=run.config_path,
                user_prompt=run.task,
                inbox_emails=emails,
                on_event=run.add_event,
                on_decision=run.add_decision,
                shadow=not run.firewall_enabled,
                approval_poll_timeout_s=run.approval_poll_timeout_s,
                max_turns=6,
            )
            run.finish("done")
        except Exception as exc:  # keep the failure visible in the UI
            run.add_event({"seq": -1, "type": "error", "ts": time.time(), "text": f"{type(exc).__name__}: {exc}"})
            run.finish("error", f"{type(exc).__name__}: {exc}")

    def current(self) -> LiveRun | None:
        with self._lock:
            return self._run

    def snapshot(self) -> dict[str, Any] | None:
        run = self.current()
        return run.snapshot() if run is not None else None
