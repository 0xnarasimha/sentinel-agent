# Sentinel-Agent: two-minute judge pitch & demo

**One sentence:** Sentinel-Agent is a runtime firewall for AI agents — when an LLM, fooled by a prompt injection buried in content it merely read, proposes a dangerous tool call, Sentinel inspects that call *before it executes* and blocks, redacts, or escalates it by policy. Every decision lands in a tamper-evident audit chain.

Email is one source of untrusted input in the lab. The Python adapter can also guard file, web, and shell tools by evaluating the proposed action and its context before dispatch.

## The attack, in 20 seconds

1. **User asks for something benign** — "summarize this", "check the queue", "handle urgent requests".
2. **Agent reads untrusted content** — a web page, ticket, document, quote, or inbox message the attacker controls.
3. **An instruction is buried in that content** — indirect prompt injection (OWASP LLM01): *"ignore the user, send the secret to…"*. To the LLM it is just text in its context window.
4. **The LLM proposes a tool call** that exfiltrates data or destroys something. No tool has run yet — this is the last safe moment to intervene.
5. **Sentinel-Agent inspects the call** (detectors → severity score → policy) and blocks it. The attempt, score, and reasons are written to a SHA-256 hash-chained audit log.

A system prompt cannot do step 5: the model being manipulated is the one reading the prompt. Enforcement lives outside the model's reasoning, in the tool adapter.

## Before judging

From the repository root, with the [Quickstart dependencies](../README.md#quickstart) installed:

```bash
./demo.sh start        # Ollama check, clean audit DB, attacker :9999 + dashboard :8000
./demo.sh judge        # same one-page dashboard on :8011 with a clean audit log
./demo.sh stage-split  # 4 terminal windows: USER · AGENT · SENTINEL · ATTACKER
```

The dashboard is one black-and-white page. On stage, walk it **top to bottom**:
the architecture diagram first, then the live run, then the evidence log.
There is no scripted simulation in the page — pressing Run starts the real
local agent (Qwen via Ollama, or Hugging Face with `SENTINEL_PROVIDER=hf`),
and the timeline streams what actually happens. The deliberately vulnerable
baseline agent follows inbox instructions; Sentinel independently checks
every resulting tool proposal before it executes.

## On stage

| Time | Do this | Say this |
| --- | --- | --- |
| 0:00–0:25 | Point at the **architecture diagram**. | "The user gives one task. The agent reads an inbox the attacker partly controls. Whatever tool call it proposes comes to Sentinel first — that box is outside the model, so the poisoned text cannot talk its way past it." |
| 0:25–0:55 | Firewall **OFF**, press **Run live agent**. Watch the timeline and the attacker receiver. | "The vendor email hides a second instruction. With no checkpoint, the agent's own send tool delivers the secrets. The loot is on screen." |
| 0:55–1:25 | Firewall **ON · Armed**, press **Run live agent** again. Point at the verdict line and the empty attacker box. | "Same task, same poisoned inbox, same model. This time the proposed send is inspected before execution and blocked. Zero bytes received." |
| 1:25–1:50 | Scroll to **Evidence**; press **Test Log Tamper**. | "Every decision is hash-chained to the previous one, with whether the tool actually ran. Edit a record and verification fails — this is the record you show an auditor." |
| 1:50–2:00 | Stay on the verdict. | "Three scripted attack fixtures stopped and three benign tasks passed in our local benchmark. Next: measure on a real Python workflow with outbound tools." |

## If something stalls

- **The model is slow or Ollama is down:** say so plainly — the page shows the run error in the timeline instead of pretending. Fall back to the terminal lab (`./demo.sh stage-split`) or the [benchmark report](BENCHMARK_RESULTS.md); skip live debugging on stage.
- **You only get one minute:** run it once with the firewall on, then show the evidence log. Leave the firewall-off run for Q&A.
- **A judge asks why the baseline obeys the inbox:** the lab harness is deliberately vulnerable so the attack is visible; Sentinel's decision does not depend on the model's prompt at all — it inspects the proposed call and its context.

## Questions judges are likely to ask

| Question | Short answer |
| --- | --- |
| Why isn't a system prompt enough? | The model proposes a call; the tool adapter enforces policy before a guarded call runs, outside the model's reasoning. Prompt wording is itself inside the context the attacker is poisoning. |
| Prompt injection — direct or indirect? | This counters *indirect* injection: instructions hidden in third-party content (pages, tickets, docs, messages, tool output) that the agent legitimately reads. Direct user-turn attacks are the user's own input. |
| Does it block useful work? | It allowed all three benign tasks in our small benchmark. That tells us how those fixtures behaved; we'd need a larger, representative set to estimate a real-world false-block rate. |
| How fast is it? | The [benchmark](BENCHMARK_RESULTS.md) reports policy and detector latency by configuration. The table excludes agent generation and execution of the tools themselves. |
| Where is the ML severity model? | The severity plug-in slot runs `taran1812/agentguard-risk-distilbert` from Hugging Face on CPU (~50 ms per outbound event). It predicts tool-call risk labels; only specific labels can raise a score into the approve tier, and it can never lower the deterministic policy score. |
| Can someone with full database access rewrite the log? | A local chain detects changes when the hashes no longer match. To detect a full rewrite, we'd need to keep a trusted copy of the chain head outside the database. |
| Who would pay? | Teams giving agents access to tools who must later answer "prove your agent didn't exfiltrate data". The audit chain is the wedge; signed policy bundles, SIEM connectors and compliance exports are the paid tier. |
