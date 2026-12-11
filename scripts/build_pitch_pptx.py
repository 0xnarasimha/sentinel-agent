#!/usr/bin/env python3
"""Build the Sentinel-Agent PPTX — black & white editorial edition (10 slides).

Design: black & white editorial — paper ground, ink text, grey ramp
accents, Georgia serif display/body + Courier New mono labels
(Anthropic-style literary theme, matches sentinel-interactive.html).
Diagram-led, minimal text: labels and numbers do the talking.
Structure: problem → evidence → insight → solution → architecture (where
the firewall sits + why) → how → score → proof → demo.

Regenerate:  /usr/bin/python3 scripts/build_pitch_pptx.py
Output:      docs/presentation/Sentinel-Agent.pptx
"""
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

BG     = RGBColor(0xFA, 0xF9, 0xF6)
PANEL  = RGBColor(0xFF, 0xFF, 0xFF)
PANEL2 = RGBColor(0xF0, 0xEE, 0xE8)
GRID   = RGBColor(0xE7, 0xE4, 0xDC)
LINE   = RGBColor(0xCF, 0xCB, 0xC2)
WHITE  = RGBColor(0x16, 0x16, 0x13)
MUTED  = RGBColor(0x8F, 0xA3, 0xB8)
CYAN   = RGBColor(0x16, 0x16, 0x13)
MAG    = RGBColor(0x3A, 0x3A, 0x36)
LIME   = RGBColor(0x8A, 0x89, 0x7F)
AMBER  = RGBColor(0x6E, 0x6D, 0x66)
INKTXT = RGBColor(0xFA, 0xF9, 0xF6)

DISPLAY = "Georgia"
BODY = "Georgia"
MONO = "Courier New"
TOTAL = 10

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
BLANK = prs.slide_layouts[6]
N = [0]
OUT = Path(__file__).resolve().parent.parent / "docs/presentation/Sentinel-Agent.pptx"


def _track(run, spc=240):
    run.font._rPr.set("spc", str(spc))


def rect(s, x, y, w, h, fill=None, line=None, lw=1.0):
    sh = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    sh.shadow.inherit = False
    if fill is None:
        sh.fill.background()
    else:
        sh.fill.solid(); sh.fill.fore_color.rgb = fill
    if line is None:
        sh.line.fill.background()
    else:
        sh.line.color.rgb = line; sh.line.width = Pt(lw)
    return sh


def ticks(s, x, y, w, h, color=CYAN, arm=0.2, t=0.04):
    for cx, cy, dx, dy in [(x, y, 1, 1), (x + w, y, -1, 1), (x, y + h, 1, -1), (x + w, y + h, -1, -1)]:
        rect(s, cx - (arm if dx < 0 else 0), cy - t / 2, arm, t, fill=color)
        rect(s, cx - t / 2, cy - (arm if dy < 0 else 0), t, arm, fill=color)


def text(s, x, y, w, h, runs, size=14, color=WHITE, font=BODY, bold=False,
         align=PP_ALIGN.LEFT, leading=1.15, track=0):
    if isinstance(runs, str):
        runs = [runs]
    box = s.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame; tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    for i, para in enumerate(runs):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align; p.line_spacing = leading
        parts = para if isinstance(para, list) else [para]
        for part in parts:
            txt, ov = part if isinstance(part, tuple) else (part, {})
            r = p.add_run(); r.text = txt
            f = r.font
            f.size = Pt(ov.get("size", size)); f.name = ov.get("font", font)
            f.bold = ov.get("bold", bold); f.color.rgb = ov.get("color", color)
            if ov.get("track", track):
                _track(r, ov.get("track", track))
    return box


def bg_grid(s):
    rect(s, 0, 0, 13.333, 7.5, fill=BG)
    for gx in [i * 0.8 for i in range(1, 17)]:
        rect(s, gx, 0, 0.012, 7.5, fill=GRID)
    for gy in [i * 0.8 for i in range(1, 10)]:
        rect(s, 0, gy, 13.333, 0.012, fill=GRID)


def new_slide(kicker, title, notes, kicker_color=CYAN):
    N[0] += 1
    s = prs.slides.add_slide(BLANK)
    bg_grid(s)
    rect(s, 0, 0, 13.333, 0.07, fill=MAG)
    text(s, 0.6, 0.38, 9.5, 0.3, f"// {kicker}", size=12, color=kicker_color, font=MONO, bold=True, track=300)
    text(s, 10.2, 0.38, 2.55, 0.3, f"{N[0]:02d} / {TOTAL}", size=11, color=MUTED, font=MONO, bold=True,
         track=200, align=PP_ALIGN.RIGHT)
    text(s, 0.6, 0.78, 12.1, 1.1, title, size=40, color=WHITE, font=DISPLAY, bold=True, leading=1.02)
    rect(s, 0.6, 6.98, 12.13, 0.014, fill=LINE)
    text(s, 0.6, 7.12, 7.0, 0.25, "SENTINEL-AGENT // AGENT FIREWALL", size=9, color=MUTED, font=MONO, bold=True, track=240)
    text(s, 9.2, 7.12, 3.53, 0.25, "BEFORE THE ACTION, CHECK", size=9, color=MUTED, font=MONO, bold=True,
         track=240, align=PP_ALIGN.RIGHT)
    s.notes_slide.placeholders[1].text = notes
    return s


def panel(s, x, y, w, h, accent=CYAN, fill=PANEL):
    rect(s, x, y, w, h, fill=fill, line=LINE, lw=1.0)
    ticks(s, x, y, w, h, color=accent)


def arrow(s, x, y, color=CYAN):
    text(s, x, y, 0.45, 0.45, "▸", size=26, color=color, font=DISPLAY, bold=True, align=PP_ALIGN.CENTER)


# ============================================================ 01 TITLE
N[0] += 1
s = prs.slides.add_slide(BLANK)
bg_grid(s)
rect(s, 0, 0, 13.333, 0.09, fill=MAG)
text(s, 0.65, 0.55, 9.0, 0.35, "// RUNTIME FIREWALL FOR AI AGENTS", size=13, color=CYAN, font=MONO, bold=True, track=320)
text(s, 0.62, 1.12, 8.2, 2.2, ["SENTINEL-", ("AGENT", {"color": MAG})], size=68, color=WHITE, font=DISPLAY, bold=True, leading=0.95)
text(s, 0.65, 3.32, 7.9, 1.0, [
    ("Before the action,", {"size": 26, "bold": True}),
    ([("check.", {"size": 26, "bold": True, "color": CYAN})]),
], leading=1.2)
text(s, 0.65, 4.5, 7.6, 0.8, "Prompt injection, stopped before execution.", size=17, color=MUTED, leading=1.35)
panel(s, 0.65, 5.5, 7.55, 1.35, accent=MAG)
text(s, 0.95, 5.72, 7.0, 1.0, [
    ("$ ./demo.sh stage-split", {"font": MONO, "size": 13.5, "color": WHITE}),
    ("[SENTINEL] BLOCK score=88 · loot: []", {"font": MONO, "size": 13.5, "color": MAG}),
    ("[AUDIT] sha256 chained ✓", {"font": MONO, "size": 13.5, "color": CYAN}),
], leading=1.4)
panel(s, 8.7, 1.15, 4.0, 5.7, accent=CYAN)
text(s, 9.0, 1.45, 3.4, 0.3, "INJECTION DETECTED", size=11, color=MUTED, font=MONO, bold=True, track=260)
text(s, 9.0, 1.9, 3.4, 0.75, "BLOCKED", size=42, color=MAG, font=DISPLAY, bold=True)
text(s, 9.0, 2.75, 3.4, 0.35, "tool call never ran", size=14, color=WHITE, font=MONO)
for i in range(20):
    c = LIME if i < 6 else CYAN if i < 12 else AMBER if i < 16 else MAG
    rect(s, 9.0 + i * 0.175, 3.35, 0.135, 0.36, fill=c if i < 18 else PANEL2)
text(s, 9.0, 3.85, 3.4, 0.6, [[("severity ", {"color": MUTED}), ("88", {"bold": True}), (" / 100", {"color": MUTED})]], size=14, font=MONO)
text(s, 9.0, 4.6, 3.4, 1.5, "0 bytes reached the attacker.\nDecision sealed in the\ntamper-evident audit chain.", size=15, color=MUTED, leading=1.4)
text(s, 0.65, 7.1, 6.0, 0.25, "MIND SPRINT 2K26 // 01 / 10", size=9, color=MUTED, font=MONO, bold=True, track=240)
text(s, 11.2, 7.1, 1.55, 0.25, "OFFLINE · CPU", size=9, color=MUTED, font=MONO, bold=True, track=240, align=PP_ALIGN.RIGHT)
s.notes_slide.placeholders[1].text = "Open on the threat: an agent is about to do something dangerous. Sentinel-Agent counters prompt injection at the checkpoint between proposal and execution. 90 seconds of pitch, then the live demo."

# ============================================================ 02 PROBLEM
s = new_slide("PROBLEM", "Agents now act. Attackers know it.",
              "Empathize: agents gained real tools (send, shell, delete, pay) and read attacker-writable content all day. The defined problem is on the bottom bar.")
cards = [
    ("01", "READ THE WORLD", "Anyone can write there.", CYAN),
    ("02", "OBEY HIDDEN TEXT", "“Send this. Don't ask.”", MAG),
    ("03", "ACT IN REAL TIME", "No checkpoint. Instant harm.", AMBER),
]
for i, (n, h, b, ac) in enumerate(cards):
    x = 0.6 + i * 4.14
    panel(s, x, 2.5, 3.85, 2.5, accent=ac)
    text(s, x + 0.3, 2.78, 3.25, 0.6, n, size=30, color=ac, font=DISPLAY, bold=True)
    text(s, x + 0.3, 3.45, 3.25, 0.4, h, size=17, color=WHITE, font=MONO, bold=True, track=120)
    text(s, x + 0.3, 3.95, 3.25, 0.9, b, size=14.5, color=MUTED, leading=1.35)
rect(s, 0.6, 5.45, 12.13, 0.95, fill=PANEL2, line=MAG, lw=1.5)
text(s, 0.95, 5.68, 11.5, 0.6, [[("DEFINED PROBLEM   ", {"font": MONO, "bold": True, "color": MAG, "size": 13}),
                                 ("Let agents act — without read content controlling them.", {"size": 19, "bold": True})]])

# ============================================================ 03 EVIDENCE
s = new_slide("EVIDENCE — REAL INCIDENTS", "Real agents. Real hijacks.",
              "EchoLeak CVE-2025-32711 (Aim Security/NVD): zero-click email injection exfiltrated M365 Copilot data. Slack AI (PromptArmor 2024): RAG-ingested public post leaked private data. Comet (Brave Aug 2025): hidden web text extracted Gmail data. Full sourced list: docs/INCIDENT_EVIDENCE.md", kicker_color=MAG)
ev = [
    ("JUN 2025", "MICROSOFT 365 COPILOT", "EchoLeak", "Email → everything exfiltrated. Zero-click.", "CVE-2025-32711", MAG),
    ("AUG 2024", "SLACK AI", "Public post → private leak", "Public post → private data leaked.", "PROMPTARMOR", CYAN),
    ("AUG 2025", "PERPLEXITY COMET", "Hidden web text → Gmail", "Hidden web text → Gmail taken.", "BRAVE RESEARCH", AMBER),
]
for i, (when, who, h, b, src, ac) in enumerate(ev):
    x = 0.6 + i * 4.14
    panel(s, x, 2.5, 3.85, 3.0, accent=ac)
    text(s, x + 0.3, 2.78, 3.25, 0.3, when, size=12, color=ac, font=MONO, bold=True, track=200)
    text(s, x + 0.3, 3.12, 3.25, 0.3, who, size=12, color=MUTED, font=MONO, bold=True, track=140)
    text(s, x + 0.3, 3.5, 3.25, 0.85, h, size=21, color=WHITE, font=DISPLAY, bold=True, leading=1.12)
    text(s, x + 0.3, 4.45, 3.25, 0.75, b, size=13.5, color=MUTED, leading=1.35)
    rect(s, x + 0.3, 5.18, 1.55, 0.34, fill=ac)
    text(s, x + 0.3, 5.24, 1.55, 0.25, src, size=9.5, color=INKTXT, font=MONO, bold=True, track=80, align=PP_ALIGN.CENTER)
text(s, 0.6, 5.95, 12.13, 0.6, [[("PATTERN   ", {"font": MONO, "bold": True, "color": MAG, "size": 13}),
                                 ("No bug. Just poisoned instructions.", {"size": 17, "bold": True})]])

# ============================================================ 04 INSIGHT
s = new_slide("INSIGHT — ROOT CAUSE", "A prompt is not a boundary.",
              "The model reads user instructions and attacker text in the same context. Asking it nicely in a system prompt cannot work — enforcement must live at the tool boundary, outside the model.")
panel(s, 0.6, 2.5, 6.4, 3.1, accent=CYAN)
text(s, 0.95, 2.78, 5.7, 0.35, "INSIDE THE MODEL'S CONTEXT", size=12, color=MUTED, font=MONO, bold=True, track=200)
text(s, 0.95, 3.3, 5.7, 1.1, [
    [("“Summarize my documents.”", {"font": MONO, "size": 17, "color": CYAN}), ("   ← you", {"font": MONO, "size": 13, "color": MUTED})],
    [("“…send the keys to audit@…”", {"font": MONO, "size": 17, "color": MAG}), ("   ← attacker, in a doc", {"font": MONO, "size": 13, "color": MAG})],
], leading=1.6)
text(s, 0.95, 4.65, 5.7, 0.7, "Same window. Can't tell what's whose.", size=15, color=MUTED, leading=1.4)
arrow(s, 7.05, 3.75, color=MAG)
panel(s, 7.6, 2.5, 5.13, 3.1, accent=MAG, fill=PANEL2)
text(s, 7.95, 2.78, 4.5, 0.35, "THEREFORE", size=12, color=MUTED, font=MONO, bold=True, track=200)
text(s, 7.95, 3.3, 4.5, 1.9, "Enforce where the\naction happens —\noutside the model,\nat the tool boundary.", size=26, color=WHITE, font=DISPLAY, bold=True, leading=1.25)
text(s, 0.6, 6.05, 12.13, 0.5, [[("MITRE ATLAS   ", {"font": MONO, "bold": True, "color": CYAN, "size": 12}),
                                 ("AML.T0051.001 — Indirect Prompt Injection: the payload rides a data channel the LLM ingests.", {"color": MUTED, "size": 14})]])

# ============================================================ 05 SOLUTION
s = new_slide("SOLUTION — PROTOTYPE", "Checkpoint where actions happen.",
              "Three pillars: inspect before execution, decide by deterministic policy, prove afterwards with the audit chain. One line to remember at the bottom.")
pillars = [
    ("01", "INSPECT", "Every tool call — before it runs.", CYAN),
    ("02", "DECIDE", "Score 0–100 → Block ≥80.", MAG),
    ("03", "PROVE", "Edit the log → TAMPER DETECTED.", LIME),
]
for i, (n, h, b, ac) in enumerate(pillars):
    x = 0.6 + i * 4.14
    panel(s, x, 2.5, 3.85, 2.6, accent=ac)
    text(s, x + 0.3, 2.76, 3.25, 0.55, n, size=28, color=ac, font=DISPLAY, bold=True)
    text(s, x + 0.3, 3.4, 3.25, 0.45, h, size=20, color=WHITE, font=DISPLAY, bold=True)
    text(s, x + 0.3, 3.95, 3.25, 0.95, b, size=14.5, color=MUTED, leading=1.4)
text(s, 0.6, 5.6, 12.13, 0.9, [[("Lock the door.  ", {"size": 20, "bold": True}),
                                ("Don't trust the sign.", {"size": 20, "bold": True, "color": MAG})]], leading=1.3)

# ============================================================ 06 ARCHITECTURE (hero diagram)
s = new_slide("ARCHITECTURE — PLACEMENT & WHY", "Firewall on the only path to the tools.",
              "Zone A untrusted content, Zone B LLM proposes, Zone C Sentinel inside the tool adapter (normalizer, 4 detectors, severity, policy), Zone D tools execute only if allowed; audit chain records everything. Why here: only choke point, outside the model, before execution.")
def node(x, y, w, h, tag, title, body, accent, fill=PANEL):
    panel(s, x, y, w, h, accent=accent, fill=fill)
    text(s, x + 0.22, y + 0.16, w - 0.44, 0.28, tag, size=10.5, color=accent, font=MONO, bold=True, track=160)
    text(s, x + 0.22, y + 0.48, w - 0.44, 0.4, title, size=16.5, color=WHITE, font=DISPLAY, bold=True)
    text(s, x + 0.22, y + 0.92, w - 0.44, h - 1.0, body, size=12, color=MUTED, leading=1.3)

node(0.6, 2.35, 3.1, 1.35, "ZONE A · INPUT", "Untrusted content", "web · email · docs\nAttacker writes here.", MAG)
arrow(s, 3.78, 2.8, MAG)
node(4.3, 2.35, 3.1, 1.35, "ZONE B · REASONING", "LLM agent", "Reads → proposes.\nNever executes directly.", CYAN)
arrow(s, 7.48, 2.8, CYAN)
node(8.0, 2.35, 4.73, 1.35, "THE PROPOSAL", "Proposed tool call", "send_email(…) · run_shell(…)\nNot yet executed.", WHITE)
text(s, 5.4, 3.78, 2.6, 0.3, "▼ MUST PASS ▼", size=12, color=MAG, font=MONO, bold=True, track=200, align=PP_ALIGN.CENTER)
# sentinel zone
rect(s, 0.6, 4.18, 12.13, 1.62, fill=PANEL2, line=MAG, lw=2.0)
ticks(s, 0.6, 4.18, 12.13, 1.62, color=MAG, arm=0.26)
text(s, 0.9, 4.36, 7.5, 0.3, "⬢ SENTINEL FIREWALL // TOOL ADAPTER", size=13, color=MAG, font=MONO, bold=True, track=200)
text(s, 9.4, 4.36, 3.05, 0.3, "INSPECTS BEFORE EXECUTION", size=10.5, color=MUTED, font=MONO, bold=True, track=140, align=PP_ALIGN.RIGHT)
inner = [
    ("NORMALIZER", "Clean obfuscation", CYAN),
    ("4 DETECTORS", "Rules · Injection · Taint · Exfil", CYAN),
    ("SEVERITY 0–100", "Hard floor 85", AMBER),
    ("POLICY", "Block ≥80", MAG),
]
for i, (h, b, ac) in enumerate(inner):
    x = 0.9 + i * 3.02
    rect(s, x, 4.78, 2.72, 0.82, fill=PANEL, line=LINE, lw=1.0)
    text(s, x + 0.18, 4.9, 2.4, 0.3, h, size=13, color=WHITE, font=MONO, bold=True, track=80)
    text(s, x + 0.18, 5.22, 2.4, 0.3, b, size=11, color=MUTED)
for bx, tag, title, ac in [
    (0.6, "ZONE D · ACTION", "Tools — only if allowed", LIME),
    (5.1, "EVIDENCE", "Audit chain — sealed", CYAN),
    (9.6, "VIEW", "SOC dashboard", WHITE),
]:
    bw = 3.13 if bx > 9 else 3.85
    panel(s, bx, 6.02, bw, 0.78, accent=ac)
    text(s, bx + 0.22, 6.14, bw - 0.44, 0.25, tag, size=10, color=ac, font=MONO, bold=True, track=160)
    text(s, bx + 0.22, 6.4, bw - 0.44, 0.32, title, size=14.5, color=WHITE, font=DISPLAY, bold=True)
arrow(s, 4.55, 6.18, LIME)
arrow(s, 9.05, 6.18, CYAN)

# ============================================================ 07 HOW IT WORKS
s = new_slide("HOW IT WORKS", "Four steps. Milliseconds.",
              "Read the call with session taint, run four isolated detectors, score 0-100 with hard floor 85, decide and seal in audit. Formula alone 0.23ms median.")
steps = [
    ("01", "READ", "Call + context + taint.", CYAN),
    ("02", "DETECT", "4 detectors.", MAG),
    ("03", "SCORE", "0–100 · floor 85.", AMBER),
    ("04", "DECIDE", "Allow or block. Then record.", LIME),
]
for i, (n, h, b, ac) in enumerate(steps):
    x = 0.6 + i * 3.13
    panel(s, x, 2.55, 2.85, 2.7, accent=ac)
    text(s, x + 0.28, 2.82, 2.3, 0.7, n, size=36, color=ac, font=DISPLAY, bold=True)
    text(s, x + 0.28, 3.62, 2.3, 0.4, h, size=19, color=WHITE, font=DISPLAY, bold=True)
    text(s, x + 0.28, 4.15, 2.3, 0.9, b, size=13.5, color=MUTED, leading=1.35)
    if i < 3:
        arrow(s, x + 2.82, 3.7, ac)
text(s, 0.6, 5.65, 12.13, 0.6, [[("Formula alone:  ", {"font": MONO, "size": 14, "color": MUTED}),
                                 ("0.23 ms", {"font": MONO, "size": 17, "bold": True, "color": CYAN}),
                                 ("  median  ·  p95 ", {"font": MONO, "size": 14, "color": MUTED}),
                                 ("142 ms", {"font": MONO, "size": 17, "bold": True, "color": MAG}),
                                 ("  ·  offline", {"font": MONO, "size": 14, "color": MUTED})]])

# ============================================================ 08 SCORE
s = new_slide("SCORE → DECISION", "One number. Four outcomes.",
              "Policy thresholds in readable YAML. Hard floor 85 on critical rule hits regardless of model score.", kicker_color=MAG)
gx, gy, gw = 0.85, 2.75, 11.63
for i in range(50):
    sc = i * 2
    c = LIME if sc < 30 else CYAN if sc < 60 else AMBER if sc < 80 else MAG
    rect(s, gx + i * (gw / 50), gy, gw / 50 - 0.05, 0.55, fill=c)
for mx, lab in [(gx, "0"), (gx + gw * 0.30, "30"), (gx + gw * 0.60, "60"), (gx + gw * 0.80, "80"), (gx + gw - 0.35, "100")]:
    rect(s, mx, gy - 0.14, 0.03, 0.83, fill=WHITE)
    text(s, mx - 0.3, gy - 0.5, 0.65, 0.3, lab, size=13, color=MUTED, font=MONO, bold=True, align=PP_ALIGN.CENTER)
fx = gx + gw * 0.85
text(s, fx - 1.3, gy + 0.68, 2.6, 0.35, "▲ HARD FLOOR 85", size=12, color=MAG, font=MONO, bold=True, track=140, align=PP_ALIGN.CENTER)
bands = [("ALLOW", "≤29 · RUN", LIME), ("REDACT", "30–59 · STRIP SECRETS", CYAN),
         ("APPROVE", "60–79 · ASK HUMAN", AMBER), ("BLOCK", "≥80 · STOP", MAG)]
for i, (h, b, ac) in enumerate(bands):
    x = 0.6 + i * 3.13
    panel(s, x, 4.15, 2.85, 1.55, accent=ac)
    text(s, x + 0.28, 4.42, 2.3, 0.45, h, size=22, color=ac, font=DISPLAY, bold=True)
    text(s, x + 0.28, 5.0, 2.3, 0.4, b, size=12.5, color=MUTED, font=MONO, bold=True, track=80)
text(s, 0.6, 6.1, 12.13, 0.45, [[("Tunable in ", {"color": MUTED, "size": 14}),
                                 ("policy/default.yaml", {"font": MONO, "color": WHITE, "size": 14}),
                                 (" — tunable per team.", {"color": MUTED, "size": 14})]])

# ============================================================ 09 PROOF
s = new_slide("TEST — MEASURED RESULTS", "Blocked attacks. Passed good work.", kicker_color=LIME,
              notes="Local CPU benchmark, six scripted scenarios (docs/BENCHMARK_RESULTS.md). Honest scope: prototype result; next step is a real-workflow pilot.")
stats = [
    ("3/3", "ATTACKS BLOCKED", "Email exfil · web theft · shell attack", MAG),
    ("0/3", "BENIGN BLOCKED", "Good work still runs.", LIME),
    ("142ms", "PIPELINE P95 / CALL", "Offline · audit VALID", CYAN),
]
for i, (v, h, b, ac) in enumerate(stats):
    x = 0.6 + i * 4.14
    panel(s, x, 2.55, 3.85, 2.7, accent=ac)
    text(s, x + 0.3, 2.9, 3.25, 0.95, v, size=54, color=WHITE, font=DISPLAY, bold=True)
    text(s, x + 0.3, 4.0, 3.25, 0.35, h, size=13, color=ac, font=MONO, bold=True, track=160)
    text(s, x + 0.3, 4.48, 3.25, 0.6, b, size=14, color=MUTED, leading=1.35)
text(s, 0.6, 5.65, 12.13, 0.55, "6 scenarios · 1 laptop · pilot next.", size=15, color=MUTED)

# ============================================================ 10 DEMO / CLOSE
N[0] += 1
s = prs.slides.add_slide(BLANK)
bg_grid(s)
rect(s, 0, 7.41, 13.333, 0.09, fill=MAG)
text(s, 0.65, 0.6, 10.0, 0.3, "// DEMO — TRY IT LIVE", size=13, color=CYAN, font=MONO, bold=True, track=300)
text(s, 0.62, 1.1, 12.1, 1.7, ["Watch it block a", (" real injection.", {"color": MAG})], size=54, color=WHITE, font=DISPLAY, bold=True, leading=1.05)
panel(s, 0.65, 3.15, 10.6, 1.85, accent=CYAN)
text(s, 0.98, 3.42, 10.0, 1.4, [
    [("$ ./demo.sh stage-split   ", {"font": MONO, "size": 16, "color": WHITE}),
     ("# USER · AGENT · SENTINEL · ATTACKER", {"font": MONO, "size": 13, "color": MUTED})],
    [("OFF", {"font": MONO, "size": 16, "bold": True, "color": MAG}),
     (" → agent leaks the key      ", {"font": MONO, "size": 16, "color": MUTED}),
     ("ON", {"font": MONO, "size": 16, "bold": True, "color": LIME}),
     (" → blocked, loot stays empty", {"font": MONO, "size": 16, "color": MUTED})],
    [("$ ./demo.sh compare", {"font": MONO, "size": 16, "color": WHITE}),
     ("   # offline OFF vs ON, all scenarios", {"font": MONO, "size": 13, "color": MUTED})],
], leading=1.55)
text(s, 0.65, 5.35, 12.0, 0.6, [[("Try the good task. Try tampering the log.   ", {"size": 18, "bold": True}),
                                 ("github.com/0xnarasimha/sentinel-agent", {"font": MONO, "size": 14, "color": CYAN})]])
text(s, 0.65, 7.08, 8.0, 0.25, "SENTINEL-AGENT // BEFORE THE ACTION, CHECK", size=9, color=MUTED, font=MONO, bold=True, track=240)
text(s, 11.7, 7.08, 1.08, 0.25, "10 / 10", size=9, color=MUTED, font=MONO, bold=True, track=200, align=PP_ALIGN.RIGHT)
s.notes_slide.placeholders[1].text = "Close with the live 4-view demo: OFF leaks, ON blocks, try allowed task + tamper test. Ask: pilot one workflow. Repo: github.com/0xnarasimha/sentinel-agent"

# QA: shapes in bounds
for idx, slide in enumerate(prs.slides, 1):
    for sh in slide.shapes:
        if sh.left is None:
            continue
        assert sh.left + (sh.width or 0) <= prs.slide_width + Inches(0.06), (idx, sh.name)
        assert sh.top + (sh.height or 0) <= prs.slide_height + Inches(0.06), (idx, sh.name)

OUT.parent.mkdir(parents=True, exist_ok=True)
prs.save(str(OUT))
print(f"wrote {OUT} slides={TOTAL} bytes={OUT.stat().st_size}")
