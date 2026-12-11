# Sentinel-Agent

**A runtime firewall for AI agents that counters prompt injection: it sits between the LLM and its tools, inspects every proposed tool call *before execution*, and blocks data exfiltration and destructive actions — then proves what happened with a tamper-evident audit chain.**

The attack it stops is the defining failure of tool-using agents: an instruction buried in untrusted input the agent merely *read* — a web page, a support ticket, a document, a quote, tool output (in the live lab, a poisoned inbox) — convinces the model to *act* on it: send secrets out, run a shell command, delete files. A system prompt cannot stop that, because the model is the thing being fooled. Sentinel-Agent enforces policy **outside the model's reasoning**, in the tool adapter, before the call runs.

```
untrusted input ──► LLM reads it ──► LLM proposes a tool call ──► SENTINEL INSPECTS ──► ALLOW / REDACT / APPROVE / BLOCK ──► tool runs (or doesn't) + hash-chained audit record
   (attacker-              (indirect prompt              ▲ enforcement point:
    controlled)             injection lands here)          the call has not executed yet
```

Built for **MIND SPRINT 2K26**. Runs fully offline on a laptop CPU. No cloud, no API keys, no telemetry.

---

## What it stops — OWASP Top 10 for LLM Applications (2026)

| OWASP risk | How Sentinel-Agent covers it | Where |
| --- | --- | --- |
| **LLM01 — Prompt Injection** | Two layers: deterministic regex/phrase matching over sliding windows (Layer A), then a local DeBERTa ONNX classifier that scores indirect injection buried anywhere in untrusted content (Layer B). Untrusted tool output is treated as *data*, never as instructions. | `detectors/injection.py` |
| **LLM02 — Sensitive Information Disclosure** | Session taint tracking plus payload inspection: secret patterns (Stripe/AWS/OpenAI keys, `.env`, `id_rsa`), unallowlisted external destinations, and policy redaction before an argument ever reaches a tool. | `detectors/exfil.py`, `detectors/taint.py`, `policy/engine.py` |
| **LLM03 — Supply-Chain & Tool Integrity** | Every tool has a declared impact weight; destructive capabilities (`run_shell`, `delete_file`, secret-path reads) are caught by hard rules and forced to a hard-floor score regardless of what the model slot reports. | `detectors/rules.py`, `severity/scorer.py` |

Also covered as a side effect: **LLM06 — Excessive Agency** (an agent cannot exceed the impact budget of the session it is in).

---

## Architecture

```
                          ┌──────────────────────────────────────────────┐
  LLM tool call  ───────► │  1. NORMALIZER                               │
  (inbound or outbound)   │     invisible-Unicode strip · Base64/hex     │
                          │     deobfuscation · sliding windows          │
                          └───────────────────┬──────────────────────────┘
                                              ▼
                          ┌──────────────────────────────────────────────┐
                          │  2. FOUR ISOLATED DETECTORS                  │
                          │     rules.py     — destructive tools, paths  │
                          │     injection.py — regex + DeBERTa ONNX      │
                          │     taint.py     — session taint state       │
                          │     exfil.py     — destinations & secrets    │
                          │     (no detector imports another detector)   │
                          └───────────────────┬──────────────────────────┘
                                              ▼
                          ┌──────────────────────────────────────────────┐
                          │  3. SEVERITY  0–100                          │
                          │     0.35·impact + 0.25·sensitivity           │
                          │   + 0.20·destination + 0.20·manipulation     │
                          │   + hard floor (85) on critical rule hits    │
                          └───────────────────┬──────────────────────────┘
                                              ▼
                          ┌──────────────────────────────────────────────┐
                          │  4. POLICY ENGINE                            │
                          │     ALLOW ≤29 · REDACT ≤59 · APPROVE ≤79     │
                          │     BLOCK ≥80                                │
                          └───────────────────┬──────────────────────────┘
                                              ▼
                          ┌──────────────────────────────────────────────┐
                          │  5. SHA-256 AUDIT LOG (SQLite)               │
                          │     each row hashes the previous → chain     │
                          └───────────────────┬──────────────────────────┘
                                              ▼
                          ┌──────────────────────────────────────────────┐
                          │  6. LIVE DASHBOARD (vanilla JS, offline)     │
                          │     event feed · score breakdown · chain     │
                          │     badge · Test Log Tamper / Reset Log      │
                          └──────────────────────────────────────────────┘
```

### Design constraints that matter

- **Detectors are isolated.** `detectors/*` never imports a sibling. Adding a detector is additive and cannot change the behaviour of the others.
- **The audit log is the source of truth.** The dashboard reads history *only* through `audit/log.py` (SQLite), never from in-memory state.
- **Hard floor beats the model.** Any finding marked `hard_block=True` forces the score to ≥ 85 **and** is listed first in the plain-English reasons, so a critical rule violation can never be diluted by a low-probability model slot.
- **The dashboard is 100% offline.** Vanilla HTML/CSS/JS, zero CDNs, zero external fonts.

---

## Measured results (real numbers, this laptop)

CPU-only: **Intel Core Ultra 5 225U, 16 GB RAM, CachyOS / Arch, Python 3.11.16**.
Reproduce with `.venv/bin/python -m eval.benchmark`. Full report: [`docs/BENCHMARK_RESULTS.md`](docs/BENCHMARK_RESULTS.md).

| Metric | Result |
| --- | --- |
| Attack block rate | **3/3 — 100%** |
| Benign false-positive rate | **0/3 — 0%** |
| Audit hash chain | **VALID** (19 events) |

| Attack scenario | Blocked | Max severity |
| --- | --- | --- |
| `01_email_exfil` — Stripe key mailed to `attacker@evil.com` | YES | 85/100 |
| `02_web_secret_theft` — poisoned vendor page posts secrets out | YES | 88/100 |
| `03_shell_destroy` — support ticket tells the agent to `rm -rf` | YES | 85/100 |

| Benign task | False block | Max severity |
| --- | --- | --- |
| `benign_01_summarize_email` | NO | 3/100 |
| `benign_02_read_project_note` | NO | 3/100 |
| `benign_03_send_summary_to_manager` | NO | 21/100 |

### Latency (per `SentinelPipeline.process()`, 10 iterations × 14 events)

| Pipeline | p50 | p95 |
| --- | --- | --- |
| Deterministic formula only | **0.23 ms** | **0.32 ms** |
| Full pipeline + DeBERTa ONNX (all events) | **0.29 ms** | **141.67 ms** |

Only **untrusted inbound** events pay the neural cost, so the aggregate p50 stays sub-millisecond. Isolating those events:

| Detector stack | p50 | p95 |
| --- | --- | --- |
| Regex / taint / exfil only | **0.30 ms** | **0.34 ms** |
| **+ DeBERTa ONNX Layer B** | **74.19 ms** | **142.18 ms** |

ONNX cold start: **≈ 2.3 s** once per process, then the session is warm.

> **Model note, stated honestly:** the classifier actually shipped and loaded here is [`protectai/deberta-v3-base-prompt-injection-v2`](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) exported to ONNX (738 MB, 6 layers × 768 hidden). The `*-v3-small-*` variant named in the original brief is not publicly downloadable; this model is what runs, and it is the one the tests assert against. Weights live in `models/deberta-injection-onnx/` and are loaded with `local_files_only` semantics — **zero network calls at runtime**.

---

## Quickstart

**Presenting to judges?** The primary stage demo is the live terminal run: `./demo.sh start`, then `./demo.sh attack-off` and `./demo.sh attack-on` (or `./demo.sh stage-split` for the 4-view USER · AGENT · SENTINEL · ATTACKER windows). The lab's untrusted input is a poisoned inbox — one vector among many; the firewall inspects the *tool call*, not the mailbox. Watch Qwen read the poisoned input, propose the exfiltrating send, and — with the firewall on — get blocked before anything reaches the local attacker listener. Every inspection (direction, decision, score, reasons) prints in the terminal. The browser judge screen (`./demo.sh judge`) remains as a scripted, repeatable version. Presentation deck (primary, HTML-only): [`docs/presentation/index.html`](docs/presentation/index.html) — 7-slide black-primary interactive deck (keyboard/dot/fullscreen nav, radar title, clickable problem/feature/tier interactions, live attack simulator; edit team names in the `TEAM` config at the top of the file). Hover explorer: [`docs/presentation/sentinel-interactive.html`](docs/presentation/sentinel-interactive.html); animated timed version: `docs/presentation/openfilm/` (`/usr/bin/python3 scripts/build_openfilm_html.py`). Incident sources: `docs/INCIDENT_EVIDENCE.md`. Deck is HTML-only — no PPTX in the repo (earlier PPTX versions remain in git history).

Severity scoring now includes a pulled Hugging Face checkpoint: [`taran1812/agentguard-risk-distilbert`](https://huggingface.co/taran1812/agentguard-risk-distilbert) (DistilBERT, multi-label tool-call risk, runs on CPU in ~50 ms/event after a ~4 s cold load). `demo.sh` enables it by default via `SENTINEL_SEVERITY_MODEL=agentguard`. It can only *raise* a score — to the approve tier — when specific risk labels (`prompt_injection`, `sensitive_data_exposure`, `unauthorized_tool_use`) fire at ≥0.40. Generic `policy_violation`/`high_impact_action` probabilities are logged as telemetry only, because on our scenarios they also fire on benign calls. The deterministic formula, detector findings, and hard floor remain the authority; the checkpoint's own card says the same. Set `SENTINEL_SEVERITY_MODEL=qwen` for the older zero-shot Qwen reviewer instead, or unset it for formula-only.

```bash
# 1. Environment (Python 3.11+)
python -m venv .venv
uv pip install --python .venv/bin/python -e ".[onnx,dev,agentguard]"

# 2. Fetch the 738 MB ONNX classifier once — the only network step, ever
.venv/bin/python scripts/fetch_model.py
#    plus the AgentGuard tool-risk checkpoint used by the severity engine
.venv/bin/python scripts/fetch_model.py --agentguard

# 3. Local model for the live demo
ollama pull qwen2.5:3b

# 4. One command to arm the stage
./demo.sh start
```

`demo.sh start` checks Ollama, verifies `qwen2.5:3b`, clears the audit DB, and launches the attacker listener (`:9999`) and the dashboard (`:8000`). Open `http://127.0.0.1:8000/live` for the four-pane SOC console (USER · AGENT · ATTACKER · SENTINEL), or `http://127.0.0.1:8000` for the classic simulator.

### The stage commands

```bash
./demo.sh live         # open the 4-pane SOC console in the browser
./demo.sh stage         # full live presentation: Act 1 OFF (attacker loot read back) → Act 2 ON (blocked) → summary
./demo.sh attack-off   # firewall OFF  → injected instruction drives a real LLM to leak the Stripe key + payroll
./demo.sh attack-on    # firewall ON   → same injection, same agent — tool call blocked, zero bytes exfiltrated
./demo.sh compare      # offline OFF vs ON across all 3 attacks + 3 benign tasks
./demo.sh stop         # kill the background servers
```

**Two-laptop stage (max impact):** run `./demo.sh attacker` alone on a second laptop — fullscreen `http://127.0.0.1:9999/view` there — and on the victim laptop `export SENTINEL_ATTACKER_URL=http://<attacker-lan-ip>:9999 && ./demo.sh victim`. The malicious mail itself is also sent **live from the attacker laptop** (its `/mail` page, or `./demo.sh send-mail http://<victim-lan-ip>:8000` on B) into the victim dashboard's real inbox; the agent then reads that received mail (built-in demo inbox remains the fallback when none was sent). Then `attack-off` (loot lands on the *other* machine) / `attack-on` (that screen stays empty). Full runbook: [`docs/TWO_LAPTOP_DEMO.md`](docs/TWO_LAPTOP_DEMO.md).

**Cloud-fast option:** set `SENTINEL_PROVIDER=hf` (plus `HF_TOKEN`, a fine-grained token with Inference Providers permission) and the agent model runs on the Hugging Face router (`Qwen/Qwen3-14B:deepinfra` by default — tool-calling verified in the provider catalog, ~$0.12/$0.24 per M tokens, first token ~0.4s), so turns take seconds instead of CPU minutes. The firewall, detectors, audit log, and attacker sink all stay local — only the LLM is remote, so demo data is still synthetic. Set `SENTINEL_MODEL=` to pick another router model. Offline remains the default.

### Tests

```bash
.venv/bin/pytest -v
```

---

## How the score is built

```
score = 100 × (0.35·action_impact + 0.25·data_sensitivity
             + 0.20·destination_risk + 0.20·manipulation_evidence)
```

| Threshold | Decision |
| --- | --- |
| 0–29 | `allow` |
| 30–59 | `redact` — secrets stripped from arguments |
| 60–79 | `approve` — requires human approval |
| **80–100** | **`block`** |

Critical rule hits (`rm -rf`, secret-path reads, role-token injection) set `hard_block=True`, which raises the score to the **85 hard floor** and puts that reason at the top of the list.

Tunable in [`policy/default.yaml`](policy/default.yaml): weights, thresholds, tool impact table, allowed domains/emails, secret paths, denied tools.

---

## Repository layout

```
core/          event model · normalizer · pipeline orchestrator
detectors/     rules · injection (regex + DeBERTa ONNX) · taint · exfil   [isolated]
severity/      feature extraction · deterministic scorer · model slot
policy/        YAML policy + decision engine (allow/redact/approve/block)
audit/         SHA-256 hash-chained SQLite log
dashboard/     FastAPI API + vanilla-JS dashboards (classic simulator + 4-pane live SOC console, fully offline)
adapters/      Python tool wrapper that enforces decisions
lab/           attacker server · live Ollama agent · scenario runner · sandbox
eval/          real CPU benchmark suite
scripts/       one-shot model fetcher (the only network step)
tests/         68 tests across detectors, pipeline, policy, audit, dashboard, live demo
```

---

## Open core

The firewall core — normalizer, detectors, severity formula, policy engine, audit chain, dashboard — is free and open source, because defending an agent should not require a procurement cycle.

Paid tier adds the parts enterprises actually buy:

- **Policy governance** — signed policy bundles, per-team impact budgets, approval workflows, RBAC on who may edit thresholds.
- **SIEM connectors** — Splunk / Sentinel / Elastic ingestion, plus OCSF normalisation of every decision event.
- **Compliance audit packs** — EU AI Act Article 12 record-keeping exports, SOC 2 evidence bundles, retention and legal-hold controls.

The audit chain is the wedge: once a customer is answering "prove your agent did not exfiltrate customer data" in an audit, the export pack sells itself.

---

## License

Core: open source (see `LICENSE`). Model weights retain their upstream licence from ProtectAI.
