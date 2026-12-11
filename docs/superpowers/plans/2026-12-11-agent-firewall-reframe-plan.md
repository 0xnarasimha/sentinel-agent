# Agent-Firewall Reframe + PPT Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Reframe Sentinel-Agent from "email demo" to "agent firewall that counters prompt injection" on every visible surface, ship a 12-slide x-shell-themed PPTX, and push to GitHub `main` — without touching engine behaviour.

**Architecture:** Copy-only changes to README/PITCH/demo.sh stage strings; a new `scripts/build_pitch_pptx.py` (python-pptx, system python) generates `docs/presentation/Sentinel-Agent.pptx` from the spec's tokens/slide list; existing pytest suite proves no behaviour change.

**Tech Stack:** Bash, Markdown, python-pptx 1.0.2 (system `/usr/bin/python3`), pytest (`.venv`)

**Spec:** `docs/superpowers/specs/2026-12-11-agent-firewall-reframe-design.md`

## Global Constraints
- Never call the product an email assistant/tool; email is one example untrusted vector.
- CLI commands and functional demo flow unchanged: `start|live|judge|inbox|attack-off|attack-on|stage|stage-split|compare|stop`.
- Benchmark numbers verbatim: 3/3 attacks blocked, 0/3 benign blocked, full-pipeline p95 ≈142 ms.
- Theme tokens verbatim from spec (ink `#0C0D0F`, magenta `#FF3D81`, Montserrat + JetBrains Mono, square lab corners).
- Do not commit untracked `docs/presentation/Sentinel-Agent-Cinematic.html` or `Sentinel-Agent-Pitch.pptx`.

## Review Focus
- Judge machine without Montserrat/JetBrains Mono → PPTX font names fall back gracefully; keep text inside shapes so fallback metrics don't overflow (short lines, generous boxes).
- `demo.sh` copy edits breaking a test that greps stage strings → run full pytest; tests currently don't reference those strings (verified by grep).
- PPTX text overflow/clipping on dense slides (5, 6, 9) → keep ≤6 lines/box, verify by extracting text + shape-bounds check in build script.
- Accidental commit of 15 MB old deck assets / untracked cinematic files → add explicit paths only.
- Push failure (auth/detached HEAD) → check `git status -sb` + `git remote -v` before commit; branch is `main...origin/main`.

---
### Task 1: Reframe visible narrative (README, PITCH, demo.sh copy)
**Files:** Modify `README.md`, `docs/PITCH.md`, `demo.sh` (strings only)
- [ ] Step 1: README hero reframed to injection→tool-call→block; stage section says email is one vector; keep all commands/numbers.
- [ ] Step 2: `docs/PITCH.md` rewritten around generic untrusted input; keep honest Q&A limits.
- [ ] Step 3: `demo.sh` stage banners/help reframed ("same agent, poisoned tool output"); no logic changes (`bash -n demo.sh`).
- [ ] Step 4: Run `.venv/bin/pytest -q` → all pass.
- [ ] Step 5: Commit `docs: reframe as agent firewall vs prompt injection`

### Task 2: Build x-shell-themed PPTX generator + deck
**Files:** Create `scripts/build_pitch_pptx.py`; Replace `docs/presentation/Sentinel-Agent.pptx`
- [ ] Step 1: Implement helpers: bg, dotted grid, corner ticks, ruled label, HUD panel, segmented gauge, footer+notes.
- [ ] Step 2: Implement 12 slides per spec with speaker notes.
- [ ] Step 3: Run `/usr/bin/python3 scripts/build_pitch_pptx.py`; assert 12 slides, file < 2 MB.
- [ ] Step 4: Verify: re-open with python-pptx, extract all text, grep forbidden framing ("email assistant", "inbox summary shouldn't"); check shapes within slide bounds.
- [ ] Step 5: Commit `feat: x-shell lab/ink themed pitch deck — agent firewall vs prompt injection`

### Task 3: Push to GitHub
- [ ] Step 1: `git status -sb`, `git log --oneline -3`, ensure only intended files staged.
- [ ] Step 2: `git push origin main`; verify with `git ls-remote` / `gh` if available.
- [ ] Step 3: Report commit SHAs + deck path to user.
