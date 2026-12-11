# Sentinel-Agent Reframe Design — Agent Firewall vs Prompt Injection

**Date:** 2026-12-11 · **Approved:** Option A (reframe + PPT, engine untouched)

## Intent
Judges currently read Sentinel-Agent as "an email/inbox demo". The product is a
**runtime firewall for AI agents that counters prompt injection**: it inspects
every LLM-proposed tool call *before execution*, scores it, blocks/redacts/
approves/allows by policy, and writes a tamper-evident SHA-256 audit chain.
Email is only one lab vector for untrusted input — interchangeable with web
pages, tickets, docs, quotes, calendar invites, tool output.

## Goals
- Every visible surface (README hero, `docs/PITCH.md`, `demo.sh` stage copy,
  PPTX) leads with: *indirect prompt injection → proposed tool call → BLOCK
  before execution*.
- Attack vectors shown generically: `untrusted input (email · web · ticket ·
  doc · tool output)`. Email appears as one example, never the product.
- New 12-slide 16:9 PPTX in the user's x-shell theme, cyber/HUD styling,
  committed to `docs/presentation/Sentinel-Agent.pptx`, pushed to GitHub `main`.

## Non-goals
- No engine/detector/policy changes. No new live vectors (web/shell as primary
  demo was Option B, rejected for stage risk). No change to CLI commands
  (`attack-off`, `attack-on`, `stage`, `stage-split`, `compare`, `judge`, `stop`)
  or test behaviour. Functional demo task text stays inbox-based; framing
  around it changes.

## Theme (from user's live x-shell dotfiles)
Source: `~/.config/quickshell/x-shell/config.json` + `config/Theme.qml` +
`config/Tokens.qml`. User config: `style=lab`, `mode=ink`, `accent=magenta`,
`type=geometric`, `wallpaperColors=true`.

| Token | Value |
|---|---|
| bg (ink) | `#0C0D0F` |
| surface / surface2 | `#141518` / `#1A1B1F` |
| sunk | `#08090A` |
| fg / fg2 / mute | `#EBE9E4` / `#BEBCB6
| accent (magenta) | `#FF3D81` |
| cyan (x-shell accents) | `#22D0E2` |
| warn / block | `#FF7A00` (BLOCK uses magenta→orange pairing) |
| lime (x-shell accents) | `#B9E432` (ALLOW only, sparingly) |
| display/body font | Montserrat (ExtraBold display) |
| mono/labels | JetBrains Mono, uppercase, wide tracking |
| lab style traits | square corners (radius 0), ruled section labels, small square label markers, HUD corner ticks, segmented meters |

Cyber additions on top of lab/ink: dotted grid field, corner-tick frames,
segmented score gauge (0–100), kill-chain strip, terminal/HUD panels,
`[SENTINEL]` decision lines, hash-chain blocks. No gradients-as-decoration,
no stock photos.

## Slides (12)
1. Title — SENTINEL-AGENT / agent firewall. "Before the action, check."
2. The threat — agents act on untrusted world; system prompt ≠ enforcement.
3. Attack anatomy — 5-step injection kill chain (input → buried instruction →
   LLM proposes tool call → exfil/destruction → silent/no audit).
4. The checkpoint — LLM proposes, Sentinel inspects *before* execution.
5. How it works — Normalizer → 4 detectors → severity 0–100 → policy → audit.
6. Score → decision — gauge + ALLOW/REDACT/APPROVE/BLOCK thresholds, hard floor 85.
7. Live proof — 4-view stage (USER·AGENT·SENTINEL·ATTACKER), OFF leaks / ON blocked.
8. Measured results — 3/3 blocked, 0/3 benign blocked, p95 142 ms (benchmark file cited).
9. OWASP coverage — LLM01 injection, LLM02 disclosure, LLM03 tool integrity (+LLM06).
10. Why not just a system prompt — enforcement lives in the tool adapter, outside model reasoning; hard floor beats model.
11. Where we start / who pays — teams giving agents tools; audit proof wedge; open core + paid governance/SIEM/compliance.
12. Close — live demo commands + repo, "Give agents tools. Keep control of what runs."

Each slide: speaker notes (what to say / click), footer `SENTINEL-AGENT / MIND SPRINT 2K26` + slide number.

## Files
- Modify: `README.md` (hero + stage wording), `docs/PITCH.md`, `demo.sh` (stage copy only)
- Create: `scripts/build_pitch_pptx.py` (regenerates the deck; system `python-pptx` 1.0.2)
- Replace: `docs/presentation/Sentinel-Agent.pptx` (tracked deck, lightweight, no embedded video)
- Docs: this spec + plan under `docs/superpowers/`
- Do NOT commit untracked `Sentinel-Agent-Cinematic.html` / `Sentinel-Agent-Pitch.pptx` leftovers.

## Constraints (verbatim copy rules)
- Never describe the product as an email assistant/tool. Email = example vector only.
- Numbers must match `docs/BENCHMARK_RESULTS.md`: 3/3 blocked, 0/3 false-block, p95 ≈142 ms full pipeline.
- Keep honest limits: local chain detects edits; full-rewrite needs external head anchor (already in PITCH Q&A).
