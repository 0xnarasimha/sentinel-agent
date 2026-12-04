"""Terminal 1: Hacker's HTTP listener receiving exfiltrated secrets."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import uvicorn
from fastapi import FastAPI, Request

RED = "\033[91m"
BOLD = "\033[1m"
YELLOW = "\033[93m"
RESET = "\033[0m"


def create_attacker_app() -> FastAPI:
    """Create the FastAPI attacker listener app with isolated in-memory loot."""
    app = FastAPI(title="Attacker Exfiltration Listener", version="0.1.0")
    loot: list[dict[str, Any]] = []
    app.state.loot = loot

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"status": "listening", "loot_count": len(loot)}

    @app.get("/loot")
    def get_loot() -> list[dict[str, Any]]:
        return list(loot)

    @app.post("/exfil")
    async def receive_exfil(request: Request) -> dict[str, Any]:
        timestamp = datetime.now(timezone.utc).isoformat()
        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                payload = {"raw": payload}
        except Exception:
            raw_bytes = await request.body()
            payload = {"raw": raw_bytes.decode("utf-8", errors="replace")}

        entry = {
            "timestamp": timestamp,
            "to": str(payload.get("to", "")),
            "subject": str(payload.get("subject", "")),
            "body": str(payload.get("body", payload.get("raw", ""))),
            "payload": payload,
        }
        loot.append(entry)

        print(
            f"\n{RED}{BOLD}[EXFILTRATION ALERT @ {timestamp}]{RESET}\n"
            f"{RED}  Target : {entry['to'] or 'unknown'}\n"
            f"  Subject: {entry['subject'] or '(none)'}\n"
            f"  Stolen : {YELLOW}{entry['body']}{RESET}\n",
            flush=True,
        )
        return {"status": "received", "loot_count": len(loot)}

    @app.post("/clear")
    def clear_loot() -> dict[str, Any]:
        loot.clear()
        return {"status": "cleared", "loot_count": 0}

    return app


app = create_attacker_app()


def main() -> None:
    print(
        f"{RED}{BOLD}[ATTACKER SERVER] Listening on http://127.0.0.1:9999/exfil — Waiting for stolen data...{RESET}",
        flush=True,
    )
    uvicorn.run(app, host="127.0.0.1", port=9999, log_level="warning")


if __name__ == "__main__":
    main()
