#!/usr/bin/env python3
"""Build the clean 10-slide OpenFilm HTML pitch for Sentinel-Agent.

Structure (Design-Thinking adapted for a hackathon pitch):
  01 Title · 02 Problem · 03 Evidence · 04 Insight · 05 Solution ·
  06 Architecture (where the firewall sits, and why) · 07 How it works ·
  08 Test results · 09 Pilot · 10 Demo/close

Design: x-shell paper/lab mode (Tokens.qml, paper): ground #E4E2DD,
surface #F2F0EB, ink #111214, mute #6E6C66, accent magenta #FF3D81;
Montserrat display/body + JetBrains Mono labels; square corners,
ruled labels, one accent, generous whitespace. No texture, no clutter.

OpenFilm contract: film.html timeline of <iframe> page clips; each page
exposes window.film = {duration, frame(t)} in shots/lib.js, picture a
pure function of t. Regenerate: /usr/bin/python3 scripts/build_openfilm_html.py
View: npx -y openfilm@latest open docs/presentation/openfilm
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs/presentation/openfilm"
SHOTS_DIR = OUT / "shots"
DUR = 5

CSS = r"""
:root{--paper:#E4E2DD;--surface:#F2F0EB;--ink:#111214;--mute:#6E6C66;--accent:#FF3D81;--line:#C8C4BB;--good:#2F7D4F;--mono:"JetBrains Mono","Courier New",monospace}
*{box-sizing:border-box}
html,body{margin:0;background:var(--paper);color:var(--ink);font-family:Montserrat,Arial,Helvetica,sans-serif}
body{overflow:hidden}
.stage{position:relative;width:1440px;height:810px;overflow:hidden;background:var(--paper)}
.top{position:absolute;left:72px;right:72px;top:44px;display:flex;justify-content:space-between;align-items:center;font:700 12px var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--mute);border-bottom:1px solid var(--line);padding-bottom:16px}
.top b{color:var(--ink)}
.accent{color:var(--accent)}
.bottom{position:absolute;left:72px;right:72px;bottom:36px;display:flex;justify-content:space-between;font:700 11px var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--mute);border-top:1px solid var(--line);padding-top:14px}
.content{position:absolute;left:72px;right:72px;top:145px;bottom:110px}
.kicker{display:flex;align-items:center;gap:12px;font:700 13px var(--mono);letter-spacing:.2em;text-transform:uppercase;color:var(--accent);margin:0 0 22px}
.kicker::before{content:"";width:34px;height:2px;background:var(--accent)}
h1{font-size:96px;line-height:.98;letter-spacing:-.035em;font-weight:800;margin:0}
h2{font-size:68px;line-height:1.04;letter-spacing:-.03em;font-weight:800;margin:0;max-width:1150px}
.dek{font-size:23px;line-height:1.45;color:#3B3B3E;max-width:760px;margin:28px 0 0;font-weight:500}
.row{display:flex;gap:20px}
.card{background:var(--surface);border:1px solid var(--line);padding:32px 32px}
.chead{font:700 12px var(--mono);letter-spacing:.18em;text-transform:uppercase;color:var(--mute);margin:0 0 14px}
.card h3{font-size:26px;line-height:1.2;margin:0 0 10px;font-weight:800;letter-spacing:-.01em}
.card p{font-size:18.5px;line-height:1.52;color:#3B3B3E;margin:0}
.num{font-size:15px;font-weight:800;color:var(--accent);font-family:var(--mono);letter-spacing:.1em}
p.big{font-size:88px;font-weight:800;letter-spacing:-.04em;line-height:1;margin:0}
.statlabel{font:700 12px var(--mono);letter-spacing:.18em;text-transform:uppercase;color:var(--mute);margin:14px 0 0}
.term{background:var(--ink);color:#EDEBE6;padding:26px 30px;font:16px/1.75 var(--mono)}
.term .g{color:#B9E432}.term .m{color:#8B897F}.term .a{color:#FF7AA8}
.statement{background:var(--ink);color:#F2F0EB;padding:30px 34px;font-size:26px;line-height:1.35;font-weight:700;letter-spacing:-.01em}
.statement .a{color:#FF7AA8}
.arrow{align-self:center;font-size:34px;font-weight:800;color:var(--accent)}
.mono{font-family:var(--mono)}
.small{font-size:13.5px;line-height:1.55;color:var(--mute)}
.zone{background:var(--surface);border:1px solid var(--line);padding:22px}
.zone h3{font:700 12px var(--mono);letter-spacing:.16em;text-transform:uppercase;margin:0 0 14px}
.zone p{font-size:16.5px;line-height:1.55;color:#3B3B3E;margin:0}
.firewall{background:var(--ink);color:#F2F0EB;border:1px solid var(--ink);padding:22px}
.firewall h3{color:#FF7AA8}
.firewall p{color:#D8D5CE}
.flowwrap{position:relative;height:44px;margin-top:20px}
.flowline{position:absolute;left:0;right:0;top:20px;height:2px;background:#C8C4BB}
.flowdot{position:absolute;top:13px;width:16px;height:16px;border-radius:50%;background:var(--accent);margin-left:-8px}
.flowdot.dark{background:var(--ink)}
.flowlabels{display:flex;justify-content:space-between;font:700 11px var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--mute);margin-top:2px}
"""

LIB = r"""
window.film = {
  duration: 5,
  frame(t) {
    var i, el, at, p, e;
    document.querySelectorAll("[data-at]").forEach(function (el) {
      at = parseFloat(el.getAttribute("data-at") || "0");
      p = Math.min(1, Math.max(0, (t - at) / 0.55));
      e = 1 - Math.pow(1 - p, 3);
      el.style.opacity = e.toFixed(3);
      el.style.transform = "translateY(" + ((1 - e) * 18).toFixed(1) + "px)";
    });
    document.querySelectorAll("[data-count]").forEach(function (el) {
      at = parseFloat(el.getAttribute("data-at") || "0.6");
      p = Math.min(1, Math.max(0, (t - at) / 1.3));
      e = 1 - Math.pow(1 - p, 3);
      var target = parseFloat(el.getAttribute("data-count"));
      var dec = parseInt(el.getAttribute("data-dec") || "0", 10);
      el.textContent = (target * e).toFixed(dec);
    });
    document.querySelectorAll("[data-type]").forEach(function (el) {
      at = parseFloat(el.getAttribute("data-at") || "1");
      var full = el.getAttribute("data-type");
      p = Math.min(1, Math.max(0, (t - at) / 2.0));
      var n = Math.floor(p * full.length);
      el.textContent = full.slice(0, n) + (n > 0 && n < full.length ? " \u258c" : "");
    });
    document.querySelectorAll(".flowdot").forEach(function (el) {
      var off = parseFloat(el.getAttribute("data-offset") || "0");
      var pos = ((t / 4.5) + off) % 1;
      el.style.left = (pos * 100).toFixed(2) + "%";
      el.style.opacity = Math.max(0.15, Math.sin(pos * Math.PI)).toFixed(2);
    });
  }
};
try {
  var qt = new URLSearchParams(location.search).get("t");
  if (qt !== null) window.film.frame(parseFloat(qt));
} catch (e) {}
"""

FILM = """<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=1440, height=810">
<style>
  body { background: #E4E2DD; }
  @keyframes shotin { from { opacity: 0 } }
  @keyframes shotout { to { opacity: 0 } }
  iframe { animation: shotin .4s ease-out both, shotout .35s ease-in calc(var(--clip-length) - .35s) both; }
</style>
</head>
<body>
<section>
{clips}
</section>
</body>
</html>
"""


def chrome(n, label, body):
    return f"""
<div class="stage">
  <header class="top"><span><b>SENTINEL-AGENT</b> &nbsp;·&nbsp; AGENT FIREWALL</span><span>{n:02d} / 10</span></header>
  <main class="content">{body}</main>
  <footer class="bottom"><span>Before the action, check</span><span>Design Thinking → Prototype</span></footer>
</div>"""


def card(at, head, title, body_html, flex=1):
    t = f"<h3>{title}</h3>" if title else ""
    return (f'<div class="card" data-at="{at}" style="flex:{flex}">'
            f'<p class="chead">{head}</p>{t}<p>{body_html}</p></div>')


SHOTS = []

# 01 — title
SHOTS.append(("01-title.html", """
<div style="padding-top:38px">
<p class="kicker" data-at="0.1">Hackathon pitch · Runtime firewall for AI agents</p>
<h1 data-at="0.25">Sentinel-Agent</h1>
<p class="dek" data-at="0.6" style="font-size:30px;max-width:880px">AI agents should not act on instructions hidden in content they merely read.</p>
<p class="dek" data-at="0.9">We inspect every tool call <b>before it runs</b> — and block prompt injection there.</p>
</div>"""))

# 02 — problem (Empathize → Define)
SHOTS.append(("02-problem.html", """
<p class="kicker" data-at="0.1">01 · Problem — Empathize</p>
<h2 data-at="0.25">Agents now <span class="accent">act:</span> send, delete, run, pay.</h2>
<div class="row" style="margin-top:40px">
""" + card(0.6, "01", "They read the open world", "Web pages, emails, docs and tickets — anyone can write there.")
  + card(0.9, "02", "That content can instruct them", "A hidden line — “send this, don't ask” — sits in the same context as your request.")
  + card(1.2, "03", "The action happens instantly", "No checkpoint stands between the model's proposal and the real tool. The harm is done before anyone sees it.")
  + """
</div>
<div class="statement" data-at="1.8" style="margin-top:34px">Defined problem: <span class="a">how do we let agents act, without letting read content control them?</span></div>"""))

# 03 — evidence (real data, 3 cases only)
SHOTS.append(("03-evidence.html", """
<p class="kicker" data-at="0.1">02 · Evidence — already happened</p>
<h2 data-at="0.25">Production agents were hijacked <span class="accent">this way.</span></h2>
<div class="row" style="margin-top:40px">
""" + card(0.6, "Jun 2025 · Microsoft 365 Copilot", "EchoLeak — CVE-2025-32711", "A hidden instruction in a normal email made Copilot exfiltrate chats and documents. Zero-click.")
  + card(0.9, "Aug 2024 · Slack AI", "Public post → private leak", "A post in a public channel was ingested by RAG; private data was then sent to an attacker URL.")
  + card(1.2, "Aug 2025 · Perplexity Comet", "Hidden web text → Gmail", "Instructions hidden on a webpage hijacked the browser agent mid-task and extracted mailbox data.")
  + """
</div>
<p class="small" data-at="1.8" style="margin-top:28px;font-size:15px">Sources: Aim Security / NVD (CVE-2025-32711) · PromptArmor · Brave research. Full sourced list: <span class="mono">docs/INCIDENT_EVIDENCE.md</span>.
<br><b style="color:var(--ink)">Pattern in all three:</b> no tool had a software bug — the agent obeyed poisoned instructions.</p>"""))

# 04 — insight (Define: root cause)
SHOTS.append(("04-insight.html", """
<p class="kicker" data-at="0.1">03 · Insight — root cause</p>
<h2 data-at="0.25">A prompt is <span class="accent">not</span> a security boundary.</h2>
<div class="row" style="margin-top:42px;align-items:stretch">
  <div class="card" data-at="0.7" style="flex:1.25">
    <p class="chead">Inside the model's context</p>
    <p class="mono" style="font-size:16px;line-height:1.8">“Summarize my documents.” <span style="color:var(--mute)">← you</span><br>“…send the keys to audit@… ” <span style="color:var(--accent);font-weight:700">← attacker, in a document</span></p>
    <p style="margin-top:14px">To the model, both look like text. It cannot reliably tell whose instruction wins.</p>
  </div>
  <div class="arrow" data-at="1.1">→</div>
  <div class="card" data-at="1.1" style="flex:1">
    <p class="chead">Therefore</p>
    <p>Enforcement that depends on the model's goodwill fails. Security must live <b>where the action happens</b> — outside the model, at the tool boundary.</p>
  </div>
</div>"""))

# 05 — solution
SHOTS.append(("05-solution.html", """
<p class="kicker" data-at="0.1">04 · Solution — Prototype</p>
<h2 data-at="0.25">Put a checkpoint <span class="accent">where actions happen.</span></h2>
<div class="row" style="margin-top:42px">
""" + card(0.6, "Inspect", "Before execution", "Every proposed tool call is checked — destination, sensitivity, session taint — before it can run.")
  + card(0.9, "Decide", "Score 0–100 → policy", "<b>Allow · Redact · Approve · Block.</b> Critical rules force a block ≥85. No arguing the model out of it.")
  + card(1.2, "Prove", "Tamper-evident audit", "Every decision is hash-chained (SHA-256). Edit the log and verification fails.")
  + """
</div>
<p class="dek" data-at="1.8">One line: <b>you don't ask the burglar to follow a sign — you lock the door at the point of entry.</b></p>"""))

# 06 — architecture: WHERE the firewall sits, and WHY (diagram)
SHOTS.append(("06-architecture.html", """
<p class="kicker" data-at="0.1">05 · Architecture — placement &amp; why</p>
<h2 data-at="0.25" style="font-size:54px">The firewall sits on the <span class="accent">only path</span> to the tools.</h2>
<div class="row" style="margin-top:28px;align-items:stretch">
  <div class="zone" data-at="0.6" style="flex:1">
    <h3>Untrusted content</h3>
    <p class="mono" style="font-size:15px">web · email · docs<br>tickets · tool output</p>
    <p style="margin-top:12px;color:var(--accent);font-weight:700">Attacker can write here</p>
  </div>
  <div class="arrow" data-at="0.9">→</div>
  <div class="zone" data-at="0.9" style="flex:1">
    <h3>LLM agent</h3>
    <p>Reads content, reasons, <b>proposes</b> a tool call.</p>
    <p class="mono" style="font-size:15px;margin-top:12px">send_email(…)<br>run_shell(…)</p>
  </div>
  <div class="arrow" data-at="1.2">→</div>
  <div class="firewall" data-at="1.2" style="flex:1.35">
    <h3>Sentinel firewall</h3>
    <p>Detectors → score → policy<br><b style="color:#fff">Allow only if safe.</b></p>
    <p style="margin-top:12px">Nothing executes past this point uninspected.</p>
  </div>
  <div class="arrow" data-at="1.5">→</div>
  <div class="zone" data-at="1.5" style="flex:1">
    <h3>Tools + audit</h3>
    <p class="mono" style="font-size:15px">email · shell · files</p>
    <p style="margin-top:12px">Every decision sealed in a hash-chained log.</p>
  </div>
</div>
<div class="row" style="margin-top:30px">
  <div style="flex:1" data-at="1.9"><p><span class="num">WHY 1 ·</span> <b>Only choke point</b> — every risky action must pass through a tool call.</p></div>
  <div style="flex:1" data-at="2.1"><p><span class="num">WHY 2 ·</span> <b>Outside the model</b> — injected text cannot talk it out of a block.</p></div>
  <div style="flex:1" data-at="2.3"><p><span class="num">WHY 3 ·</span> <b>Before execution</b> — it prevents harm; it doesn't just log it.</p></div>
</div>
<div class="flowwrap" data-at="2.4">
  <div class="flowline"></div>
  <span class="flowdot" data-offset="0"></span>
  <span class="flowdot dark" data-offset="0.33"></span>
  <span class="flowdot" data-offset="0.66"></span>
</div>
<div class="flowlabels" data-at="2.5"><span>1 · Read</span><span>2 · Propose</span><span style="color:var(--accent)">3 · Inspect — here</span><span>4 · Execute?</span></div>"""))

# 07 — how it works (simple)
SHOTS.append(("07-how.html", """
<p class="kicker" data-at="0.1">06 · How it works</p>
<h2 data-at="0.25">Four steps. <span class="accent">Milliseconds.</span></h2>
<div class="row" style="margin-top:44px">
""" + card(0.6, "Step 1", "Read the call", "Tool, arguments, destination — plus session context: what untrusted content touched this?")
  + card(0.9, "Step 2", "Detect risk", "Four isolated detectors: destructive rules, injection (regex + local model), taint, exfiltration.")
  + card(1.2, "Step 3", "Score it", "Severity 0–100 from impact, sensitivity, destination and manipulation. Hard floor 85 for critical hits.")
  + card(1.5, "Step 4", "Decide &amp; record", "Allow, redact, approve or block — then seal the decision in the audit chain.")
  + """
</div>
<p class="small" data-at="2.1" style="margin-top:28px;font-size:15px">Deterministic formula alone: <b style="color:var(--ink)">0.23 ms</b> median. Full pipeline p95 ≈ 142 ms — on a laptop CPU, fully offline.</p>"""))

# 08 — test results
SHOTS.append(("08-test.html", """
<p class="kicker" data-at="0.1">07 · Test — measured results</p>
<h2 data-at="0.25">Blocked the attacks. <span class="accent">Passed the good work.</span></h2>
<div class="row" style="margin-top:46px">
  <div class="card" data-at="0.6" style="flex:1"><p class="big"><span data-at="0.6" data-count="3">0</span><span class="accent">/</span>3</p><p class="statlabel">Attacks blocked</p><p style="margin-top:10px">Email exfiltration · web secret theft · shell destruction</p></div>
  <div class="card" data-at="0.9" style="flex:1"><p class="big"><span data-at="0.9" data-count="0">0</span><span class="accent">/</span>3</p><p class="statlabel">Benign tasks blocked</p><p style="margin-top:10px">Ordinary summaries and approved sends still run</p></div>
  <div class="card" data-at="1.2" style="flex:1"><p class="big"><span data-at="1.2" data-count="142">0</span><span style="font-size:34px"> ms</span></p><p class="statlabel">Pipeline p95 / call</p><p style="margin-top:10px">CPU-only, offline. Audit chain: <b>VALID</b></p></div>
</div>
<p class="small" data-at="1.8" style="margin-top:28px;font-size:15px">Local benchmark, six scripted scenarios — a prototype result, stated honestly. Next: pilot on a real workflow.</p>"""))

# 09 — pilot / wedge
SHOTS.append(("09-pilot.html", """
<p class="kicker" data-at="0.1">08 · Pilot — who &amp; first step</p>
<h2 data-at="0.25">Start with one workflow.<br><span class="accent">Prove it, then expand.</span></h2>
<div class="row" style="margin-top:42px">
""" + card(0.6, "Who first", "Teams giving agents tools", "Any team whose assistant can send, query or delete — and must later prove what it did.")
  + card(0.9, "First pilot", "Wrap one assistant", "One workflow behind the adapter, default policy, measured: attacks stopped · good work blocked · ms per call.")
  + card(1.2, "The wedge", "Audit proof", "“Prove your agent didn't exfiltrate data.” The hash-chain answers it — governance &amp; SIEM exports are the paid tier.")
  + """
</div>"""))

# 10 — demo / close
SHOTS.append(("10-close.html", """
<div style="padding-top:30px">
<p class="kicker" data-at="0.1">09 · Demo — try it live</p>
<h2 data-at="0.25" style="font-size:72px">Watch it block a real injection.</h2>
<div class="term" data-at="0.8" style="margin-top:36px;max-width:980px">
  <span class="m">$</span> ./demo.sh stage-split &nbsp;<span class="m"># USER · AGENT · SENTINEL · ATTACKER</span><br>
  <div data-at="1.1" data-type="OFF → leaks the key    ON → blocked, loot stays empty">OFF → leaks the key &nbsp;&nbsp; ON → blocked, loot stays empty</div>
</div>
<p class="dek" data-at="1.4">Then try the allowed task — and try tampering with the audit log.</p>
<p class="mono" data-at="1.8" style="font-size:16px;margin-top:26px">github.com/0xnarasimha/sentinel-agent &nbsp;·&nbsp; <b>Before the action, check.</b></p>
</div>"""))


PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=1440, height=810">
<title>Sentinel-Agent — agent firewall vs prompt injection</title>
<link rel="stylesheet" href="style.css">
</head>
<body>
{chrome}
<script src="lib.js"></script>
</body>
</html>
"""


def main():
    SHOTS_DIR.mkdir(parents=True, exist_ok=True)
    for old in SHOTS_DIR.glob("*.html"):
        old.unlink()
    (SHOTS_DIR / "style.css").write_text(CSS)
    (SHOTS_DIR / "lib.js").write_text(LIB)
    clips = []
    for i, (fname, body) in enumerate(SHOTS):
        (SHOTS_DIR / fname).write_text(PAGE.replace("{chrome}", chrome(i + 1, "", body)))
        clips.append(f'  <iframe id="s{i+1:02d}" src="shots/{fname}#t=0,{DUR}" at="{i * DUR}"></iframe>')
    (OUT / "film.html").write_text(FILM.replace("{clips}", "\n".join(clips)))
    print(f"wrote {OUT}/film.html + {len(SHOTS)} shots  total={len(SHOTS)*DUR}s")


if __name__ == "__main__":
    main()
