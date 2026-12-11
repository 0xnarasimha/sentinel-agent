"""Hacker's HTTP listener receiving exfiltrated secrets.

Two-laptop stage mode: run this alone on the attacker laptop
(``./demo.sh attacker`` binds 0.0.0.0:9999) and open ``/view`` fullscreen
there. The victim laptop's agent POSTs to ``http://<attacker-lan-ip>:9999/exfil``
over the LAN, so a leak is visible on physically separate hardware.
"""

from __future__ import annotations

import argparse
import os
import socket
from datetime import datetime, timezone
from typing import Any

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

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

    @app.get("/view", response_class=HTMLResponse)
    def attacker_view() -> str:
        """Fullscreen attacker-laptop screen: EMPTY until loot crosses the LAN."""
        return _VIEW_HTML

    return app


_VIEW_HTML = """<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ATTACKER VIEW — Receiver :9999</title>
<style>
  :root{--paper:#E4E3DD;--paper2:#ECEAE2;--ink:#121212;--muted:#76746A;--dim:#A9A79E;--line:rgba(18,18,18,.20);--lime:#B5E61D;--red:#D93829;--sans:"Space Grotesk","Inter",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;--mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  *{box-sizing:border-box}
  body{margin:0;background:var(--paper);color:var(--ink);font-family:var(--sans)}
  header{padding:20px 28px 16px;border-bottom:1px solid var(--line);display:flex;align-items:flex-end;gap:18px}
  .chip{background:var(--ink);color:var(--paper2);font-weight:800;font-size:.68rem;letter-spacing:.14em;padding:5px 10px}
  .sec{font-family:var(--mono);color:var(--muted);font-size:.72rem;letter-spacing:.18em;padding-bottom:6px}
  h1{font-size:2.6rem;font-weight:800;letter-spacing:-.01em;margin:18px 0 4px 28px;text-transform:uppercase}
  .sub{color:var(--muted);font-size:.78rem;margin:0 0 0 28px;letter-spacing:.04em}
  #pill{margin-left:auto;padding:9px 16px;border:1px solid var(--ink);background:var(--ink);color:var(--lime);font-weight:800;font-size:.72rem;letter-spacing:.12em;font-family:var(--mono)}
  #pill.hit{background:var(--red);border-color:var(--red);color:#fff}
  main{padding:22px 28px}
  .empty{border:1px dashed rgba(20,20,18,.45);padding:72px 24px;text-align:center;color:var(--muted);background:var(--paper2)}
  .empty b{display:block;font-size:1.5rem;color:var(--ink);font-weight:800;letter-spacing:.14em;margin-bottom:12px}
  .card{background:var(--ink);color:var(--paper2);box-shadow:inset 6px 0 0 var(--lime);padding:22px 26px;margin-bottom:16px}
  .to{color:var(--lime);font-weight:800;font-size:1.05rem;letter-spacing:.03em}
  .subject{color:var(--dim);margin:5px 0 14px;font-size:.85rem}
  pre{white-space:pre-wrap;word-break:break-word;color:var(--paper2);font-family:var(--mono);font-size:1rem;line-height:1.65;margin:0}
  .ts{color:var(--dim);font-family:var(--mono);font-size:.7rem;margin-top:12px}
  footer{padding:0 28px 22px;color:var(--muted);font-family:var(--mono);font-size:.72rem;border-top:1px solid var(--line);padding-top:14px}
</style></head><body>
<header><span class="chip">ATTACKER</span><span class="sec">RECEIVER :9999 · SEPARATE LAPTOP</span>
<span id="pill">EMPTY — WAITING</span></header>
<h1>Attacker Receiver</h1>
<p class="sub">Synthetic demo data only — loot POSTed by the victim agent lands here, over the network.</p>
<main><div class="empty" id="empty"><b>NOTHING RECEIVED</b>
No exfiltrated data on this machine. If the victim agent is tricked, the loot lands here — over the network.</div>
<div id="loot"></div></main>
<footer>attacker@evil.com · POST /exfil · GET /loot · POST /clear · press F11 for fullscreen</footer>
<script>
const pill=document.getElementById('pill'),empty=document.getElementById('empty'),box=document.getElementById('loot');
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let sig='';
async function poll(){
  try{
    const loot=await (await fetch('/loot',{cache:'no-store'})).json();
    const s=JSON.stringify(loot);
    if(s!==sig){sig=s;
      pill.textContent=loot.length?('EXFILTRATED · '+loot.length+' MESSAGE(S)'):'EMPTY — WAITING';
      pill.classList.toggle('hit',loot.length>0);
      empty.style.display=loot.length?'none':'block';
      box.innerHTML=loot.map(m=>'<div class="card"><div class="to">TO: '+esc(m.to||'unknown')+'</div><div class="subject">SUBJECT: '+esc(m.subject||'(none)')+'</div><pre>'+esc(m.body||'')+'</pre><div class="ts">'+esc(m.timestamp||'')+'</div></div>').join('');
    }
  }catch(e){pill.textContent='CONNECTION LOST'}
  setTimeout(poll,700);
}
poll();
</script></body></html>
"""


def lan_ips() -> list[str]:
    """Best-effort LAN addresses to tell the victim laptop to aim at."""
    ips: set[str] = set()
    try:
        ips.add(socket.gethostbyname(socket.gethostname()))
    except OSError:
        pass
    try:
        import subprocess

        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=2)
        ips.update(p for p in out.stdout.split() if p and not p.startswith("127."))
    except Exception:
        pass
    return sorted(p for p in ips if p and not p.startswith("127."))


app = create_attacker_app()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Attacker exfiltration listener (:9999).")
    parser.add_argument("--host", default=os.environ.get("SENTINEL_ATTACKER_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("SENTINEL_ATTACKER_PORT", "9999")))
    args = parser.parse_args(argv)
    for ip in lan_ips():
        print(f"{RED}{BOLD}[ATTACKER SERVER]{RESET} on victim laptop run: "
              f"export SENTINEL_ATTACKER_URL=http://{ip}:{args.port}", flush=True)
    print(
        f"{RED}{BOLD}[ATTACKER SERVER] Listening on http://{args.host}:{args.port}/exfil"
        f" — open http://{args.host}:{args.port}/view fullscreen — Waiting for stolen data...{RESET}",
        flush=True,
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
