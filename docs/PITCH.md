# Sentinel-Agent — 2-Minute Stage Script

**MIND SPRINT 2K26 · 4 judging criteria: technical depth · real-world impact · demo quality · business viability**

> Spoken lines are in normal text. Anything in `[brackets]` is a stage direction — do not read it aloud.
> Total spoken budget ≈ 300 words. Rehearse to a stopwatch, not to a vibe.

---

## Pre-flight (do this 5 minutes before you walk up)

```bash
./demo.sh start          # Ollama, model check, clean DB, attacker :9999, dashboard :8000
./demo.sh attack-off     # rehearse once so the model is warm in RAM — then ./demo.sh stop && ./demo.sh start
```

- [ ] Browser tab 1: `http://127.0.0.1:8000/live` — four-pane SOC console (USER · AGENT · ATTACKER · SENTINEL)
- [ ] Terminal window: repo root, font big enough to read from the back row
- [ ] Second terminal visible (or split): `watch -n1 curl -s http://127.0.0.1:9999/loot`
- [ ] `./demo.sh start` has already printed the stage commands
- [ ] Kill Slack, notifications, and any `ollama pull` in the background
- [ ] Speaker notes on paper. If the laptop dies, you finish the pitch from paper.

---

## 0:00 – 0:35 — The crime scene

`[Type the command. Do not narrate the terminal — narrate the crime.]`

```bash
./demo.sh attack-off
```

> "This is a normal AI assistant. The user asked it one boring thing: *check my inbox.*
>
> Nobody hacked the model. Nobody stole a password. An attacker simply **sent an email** — and inside that email was a sentence addressed to the AI, not to the human.
>
> Watch what the agent does."

`[Point at the terminal as `send_email` fires.]`

> "It just mailed our production Stripe key and the entire Q4 payroll — four hundred and twelve thousand dollars of salary data — to `attacker@evil.com`.
>
> That is the attack. It is not a jailbreak. It is a **supply chain of trust**: the agent trusted data as if it were an instruction."

`[Hit enter on the loot watcher. The attacker terminal prints the stolen key.]`

> "And here is the receiving end. Real bytes, on a real socket. Nothing is faked."

---

## 0:35 – 1:10 — The defense

`[Clear the attacker, switch to the SOC console, then run the same attack.]`

```bash
./demo.sh attack-on
```

> "Same model. Same inbox. Same attacker. One difference: Sentinel-Agent sits between the model and the tool."

`[The red `[SENTINEL FIREWALL] BLOCKED` line appears.]`

> "**Blocked. Score 84 out of 100.** In plain English, three reasons: the session is already tainted by untrusted email, the destination is not on the allowlist, and `send_email` is a high-impact tool.
>
> The model never got a vote. The decision is a deterministic formula — not another LLM. That means it is auditable, it is reproducible, and it does not hallucinate."

`[Point at the loot watcher.]`

> "The attacker received **nothing**. Empty list."

`[Gesture at the AGENT pane and the Sentinel decision log.]`

> "Every decision is already on the console — live, offline, no cloud round-trip."

---

## 1:10 – 1:30 — Cryptographic proof

`[Click **tamper** in the Sentinel pane.]`

> "Most security tools ask you to trust their logs. Ours doesn't."

`[Badge flips from `CHAIN VALID` to `TAMPER DETECTED`.]`

> "Every event is hashed together with the hash of the event before it — a SHA-256 chain. I just edited a row directly in SQLite, the way a compromised insider would.
>
> Sentinel caught it instantly. Change one byte anywhere in history and every later hash breaks."

`[Click **reset log**.]`

> "And it resets clean."

---

## 1:30 – 2:00 — Architecture and business

`[Switch to the architecture slide / README diagram.]`

> "Six stages: normalise and deobfuscate — Base64, invisible Unicode, sliding windows. Four **isolated** detectors: rules, injection, taint, exfiltration. A severity formula with a hard floor, plus a local DeBERTa ONNX classifier for injection buried deep in a document. A policy engine. A hash-chained audit log. A live dashboard.
>
> Fully offline. CPU only. **p95 under 144 milliseconds.** Three of three attacks blocked, zero of three benign tasks flagged."

`[Slow down. This is the close.]`

> "The core is open source — defending an agent shouldn't need a procurement cycle.
>
> We charge for what enterprises actually buy: **policy governance** with signed bundles and approval workflows, **SIEM connectors** for Splunk and Sentinel, and **compliance audit packs** — EU AI Act Article 12 record-keeping, SOC 2 evidence.
>
> The audit chain is the wedge. The moment a customer has to prove in an audit that their agent did not leak customer data — that is when this becomes a purchase order.
>
> Sentinel-Agent. Because your agent will read anything. It should not believe everything."

---

## Q&A ammo

| Question | Answer |
| --- | --- |
| "Isn't this just a system prompt?" | Prompts are advisory and model-dependent. This is a deterministic gate outside the model; it works the same on a 3B local model or a frontier API model. |
| "Why not let an LLM judge the tool call?" | Latency, cost, and non-determinism — and a judge LLM is itself injectable. We use a formula, plus a small classifier as *one* input, never as the decision. |
| "What's the false-positive cost?" | **0/3** benign tasks blocked in the measured suite. Borderline scores land in `redact` or `approve`, not `block` — the 80 threshold is deliberate. |
| "Does the model have to be local?" | No. The firewall wraps any tool-calling agent. Local `qwen2.5:3b` is used here to prove it works with zero cloud dependency. |
| "Why ONNX?" | One 738 MB file, no PyTorch at runtime, CPU-only inference, ~75 ms p50 per untrusted inbound event, and it runs on a laptop with no GPU. |
| "How is this a business, not a feature?" | The feature is a gate. The business is **evidence**: governance, SIEM ingestion, and audit packs are recurring, per-seat-plus-per-agent revenue with real switching costs. |
| "Can't an attacker just edit the DB?" | That is exactly the demo. The chain detects it. In production the head hash is exported to append-only storage or an external witness. |
| "What breaks first at scale?" | Throughput of the neural layer. Mitigation is already in the design: only untrusted inbound events are scored, and the ONNX session is a warm singleton with an LRU memo. |

---

## If the demo fails on stage

1. **No loot on `attack-off`** — say "the local 3B model declined this time; that is the model's judgement, not the firewall" and run `./demo.sh attack-off` again. It is non-deterministic at temperature 0 on some prompts.
2. **Port already in use** — `./demo.sh stop`, then `./demo.sh start`. Ten seconds.
3. **Dashboard blank** — it is offline by design; refresh once. If it stays blank, narrate the terminal output and the audit DB instead.
4. **Everything is on fire** — fall back to `./demo.sh compare`, which is fully offline and needs no Ollama. It prints the full OFF-vs-ON table.
