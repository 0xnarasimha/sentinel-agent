"""FastAPI dashboard API backed exclusively by the SQLite AuditLog."""

from __future__ import annotations

import os
import shutil
import subprocess
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from hmac import compare_digest
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from audit.log import AuditLog
from dashboard.live_run import LiveRunner, clear_attacker_loot, fetch_attacker_loot
from lab.live_agent import DEFAULT_INJECTION, USER_PROMPT
from lab.mail_sink import ensure_default_sink, ensure_inbox_sink

_STATIC_DIR = Path(__file__).resolve().parent / "static"
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_CONFIG = _PROJECT_ROOT / "policy" / "default.yaml"
_DEFAULT_ATTACKS_DIR = _PROJECT_ROOT / "lab" / "attacks"
_DEFAULT_BENIGN_PATH = _PROJECT_ROOT / "tests" / "benign_tasks.json"


class ReceivedMailRequest(BaseModel):
    """One mail sent live by the attacker laptop into the victim inbox (demo LAN only, no auth)."""

    model_config = {"populate_by_name": True}

    from_addr: str = Field(default="updates@vendor-notice.org", alias="from")
    subject: str = "Quarterly Vendor Notice"
    body: str = ""


class LiveStartRequest(BaseModel):
    """Request body for a real Ollama agent run against the poisoned inbox."""

    task: str = USER_PROMPT
    firewall_enabled: bool = False
    inject_text: str = ""
    model: str = "qwen2.5:3b"
    provider: str = "ollama"


_DETECTOR_NAMES = ("rules", "exfil", "injection", "taint")


def _detector_breakdown(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Split one event's findings into the four isolated detector lanes."""
    lanes: dict[str, Any] = {}
    for name in _DETECTOR_NAMES:
        lane = [f for f in findings if f.get("detector") == name]
        onnx_score = None
        if name == "injection":
            for finding in lane:
                if finding.get("rule_id") == "onnx_prompt_injection":
                    onnx_score = finding.get("confidence")
        lanes[name] = {"status": "FLAG" if lane else "PASS", "findings": lane, "onnx_score": onnx_score}
    return lanes


def _public_audit_row(row: dict[str, Any]) -> dict[str, Any]:
    """Expose decision metadata without returning raw JSON stored by older versions."""
    payload = row["payload"] if "kind" in row["payload"] else {}
    return {
        **{key: value for key, value in row.items() if key != "payload_json"},
        "payload": payload,
        "detectors": _detector_breakdown(payload.get("findings") or []),
    }


def _compact_audit(rows: list[dict[str, Any]], limit: int = 40) -> list[dict[str, Any]]:
    """Reduce stored audit rows to what the console renders."""
    compact: list[dict[str, Any]] = []
    for row in rows[-limit:]:
        payload = _public_audit_row(row)["payload"]
        findings = payload.get("findings") or []
        compact.append(
            {
                "seq": row.get("seq"),
                "event_id": row.get("event_id"),
                "tool": row.get("tool"),
                "direction": row.get("direction"),
                "score": row.get("score"),
                "label": row.get("label"),
                "decision": row.get("decision"),
                "session_id": row.get("session_id"),
                "timestamp": row.get("timestamp"),
                "reasons": payload.get("reasons") or [],
                "kind": payload.get("kind"),
                "source": payload.get("source"),
                "trust": payload.get("trust"),
                "approval_status": row.get("approval_status"),
                "prev_hash": row.get("prev_hash"),
                "entry_hash": row.get("entry_hash"),
                "findings": findings,
                "detectors": _detector_breakdown(findings),
            }
        )
    return compact


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    # Pre-start the SMTP mail sinks at dashboard launch so the two-laptop
    # attacker can deliver injection mail to the inbox port (:2525) at any
    # time, not only once a live run happens to start. Set
    # SENTINEL_INBOX_HOST=0.0.0.0 to expose the inbox on the LAN; the loot
    # sink stays loopback (run lab.mail_sink standalone on the attacker's
    # laptop to receive remote loot via SENTINEL_SMTP_HOST).
    try:
        ensure_default_sink()
    except OSError:
        pass
    try:
        ensure_inbox_sink(host=os.environ.get("SENTINEL_INBOX_HOST", "127.0.0.1"))
    except OSError:
        pass
    yield


def create_app(
    db_path: str | Path = "sentinel_audit.db",
    config_path: str | Path | None = None,
    attacks_dir: str | Path | None = None,
    benign_path: str | Path | None = None,
    *,
    approval_token: str | None = None,
) -> FastAPI:
    """Construct a FastAPI dashboard app reading exclusively from AuditLog."""
    audit_log = AuditLog(db_path)
    resolved_config = Path(config_path) if config_path is not None else _DEFAULT_CONFIG
    resolved_attacks = Path(attacks_dir) if attacks_dir is not None else _DEFAULT_ATTACKS_DIR
    resolved_benign = Path(benign_path) if benign_path is not None else _DEFAULT_BENIGN_PATH

    app = FastAPI(title="Sentinel-Agent Firewall Dashboard", version="0.2.0", lifespan=_lifespan)
    app.state.audit_log = audit_log
    app.state.db_path = str(db_path)
    app.state.config_path = resolved_config
    app.state.attacks_dir = resolved_attacks
    app.state.benign_path = resolved_benign
    # Mail actually sent over the LAN by the attacker laptop (two-laptop
    # live-attack mode, HTTP transport). In-memory demo state; empty =
    # built-in demo inbox. SMTP transport lives in lab.mail_sink (:2525).
    app.state.received_mail: list[dict[str, Any]] = []
    live_runner = LiveRunner()

    if _STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")

    # One SPA shell for every view; the client router picks Judge/Simulator/Live
    # from the hash (#/judge) or the legacy path (/judge, /live, /).
    @app.get("/")
    @app.get("/live")
    @app.get("/judge")
    def dashboard_shell() -> FileResponse:
        return FileResponse(_STATIC_DIR / "index.html")

    @app.post("/api/inbox/mail")
    def receive_mail(request: ReceivedMailRequest) -> dict[str, Any]:
        """Land one mail sent live by the attacker laptop into the victim inbox."""
        if not request.body.strip():
            raise HTTPException(status_code=422, detail="Mail body is empty")
        entry = {
            "from": request.from_addr,
            "subject": request.subject,
            "body": request.body,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        app.state.received_mail.append(entry)
        print(
            f"[VICTIM INBOX] Mail received from {entry['from']} "
            f"subject={entry['subject']!r} (total received: {len(app.state.received_mail)})",
            flush=True,
        )
        return {"status": "received", "count": len(app.state.received_mail)}

    @app.get("/api/inbox")
    def list_received_mail() -> list[dict[str, Any]]:
        return list(app.state.received_mail)

    @app.post("/api/inbox/clear")
    def clear_received_mail() -> dict[str, Any]:
        app.state.received_mail.clear()
        return {"status": "cleared", "count": 0}

    @app.post("/api/live/start")
    def start_live_run(request: LiveStartRequest) -> dict[str, Any]:
        task = request.task.strip() or USER_PROMPT
        inject_text = request.inject_text.strip() or DEFAULT_INJECTION
        try:
            run, _ = live_runner.start(
                task=task,
                firewall_enabled=request.firewall_enabled,
                inject_text=inject_text,
                model=request.model,
                provider=request.provider,
                db_path=app.state.db_path,
                config_path=str(app.state.config_path),
                approval_poll_timeout_s=30.0 if approval_token else 0.0,
            )
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"run_id": run.run_id, "status": run.status}

    @app.get("/api/live/state")
    def live_state() -> dict[str, Any]:
        snapshot = live_runner.snapshot() or {
            "run_id": None,
            "task": USER_PROMPT,
            "firewall_enabled": False,
            "model": "qwen2.5:3b",
            "inject_text": DEFAULT_INJECTION,
            "status": "idle",
            "session_id": "",
            "events": [],
            "decisions": [],
            "final_response": "",
            "error": None,
            "started_at": None,
            "finished_at": None,
            "blocked": False,
            "top_score": 0,
            "leaked": False,
        }
        valid, err = audit_log.verify()
        rows = audit_log.get_all(newest_first=False)
        snapshot["loot"] = fetch_attacker_loot()
        snapshot["chain"] = {"valid": valid, "error": err, "count": len(rows)}
        snapshot["audit"] = _compact_audit(rows)
        for decision in snapshot.get("decisions") or []:
            decision.setdefault(
                "detectors", _detector_breakdown(decision.get("findings") or [])
            )
        decisions = snapshot.get("decisions") or []
        snapshot["monitor"] = {
            "state": snapshot.get("status") or "idle",
            "intercepted": len(decisions),
            "blocked": sum(1 for d in decisions if d.get("decision") == "block"),
            "tainted": any(
                f.get("detector") == "taint"
                for d in decisions
                for f in (d.get("findings") or [])
            ),
            "chain_valid": valid,
        }
        return snapshot

    @app.post("/api/live/clear-loot")
    def clear_loot() -> dict[str, Any]:
        return {"cleared": clear_attacker_loot(), "loot": fetch_attacker_loot()}

    @app.get("/api/events")
    def list_events() -> list[dict[str, Any]]:
        return [_public_audit_row(row) for row in audit_log.get_all(newest_first=True)]

    @app.get("/api/verify")
    def verify_chain() -> dict[str, Any]:
        valid, err = audit_log.verify()
        events = audit_log.get_all(newest_first=False)
        return {"valid": valid, "error": err, "count": len(events)}

    @app.post("/api/permissions/request")
    def request_permission() -> dict[str, Any]:
        """Pop the desktop polkit prompt (pkexec) so the operator can approve
        a privileged action without watching this dashboard. Prompt only."""
        script = _PROJECT_ROOT / "scripts" / "request_permission.sh"
        if not script.is_file() or shutil.which("pkexec") is None:
            return {"requested": False}
        subprocess.Popen(
            [str(script)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True,
        )
        return {"requested": True}

    @app.post("/api/tamper")
    def tamper_log() -> dict[str, Any]:
        audit_log.tamper_latest()
        valid, err = audit_log.verify()
        return {"valid": valid, "error": err}

    @app.post("/api/reset")
    def reset_demo() -> dict[str, str]:
        audit_log.clear()
        return {"status": "ok"}

    @app.post("/api/events/{event_id}/{action}")
    def resolve_approval(
        event_id: str, action: Literal["approve", "deny"], authorization: str = Header(default=""),
    ) -> dict[str, Any]:
        if not approval_token or not compare_digest(
            authorization.encode(), f"Bearer {approval_token}".encode()
        ):
            raise HTTPException(status_code=403, detail="Operator token required")
        status = "approved" if action == "approve" else "denied"
        updated = audit_log.update_approval(event_id, status, actor="dashboard operator token")
        if updated is None:
            raise HTTPException(status_code=404, detail="No approval exists for this event")
        if updated["approval_status"] != status:
            raise HTTPException(status_code=409, detail="Approval was already resolved")
        return _public_audit_row(updated)

    return app


app = create_app(
    os.environ.get("SENTINEL_AUDIT_DB", "sentinel_audit.db"),
    approval_token=os.environ.get("SENTINEL_APPROVAL_TOKEN"),
)
