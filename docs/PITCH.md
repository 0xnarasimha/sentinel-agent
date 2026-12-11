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
./demo.sh judge        # scripted, repeatable browser walkthrough (:8011)
# or the stronger live run:
./demo.sh start        # Ollama check, clean audit DB, attacker :9999 + dashboard :8000
./demo.sh stage-split  # 4 windows: USER · AGENT · SENTINEL · ATTACKER
```

Use the judge screen on stage. It compares three runs using the same scripted tool proposal, a disposable database, and a synthetic mailbox. Exact authorization is enforced by policy without model inference. The live Qwen lab is useful for Q&A: its deliberately vulnerable baseline follows inbox instructions, while Sentinel independently checks the resulting tool proposals.

Rehearse the four steps once. Click **Restart demo** and leave the judge screen open. The evidence panel under the steps reads the same audit log live; use its **Open full audit console in a new tab** link for a second tab showing the full event list from the same server.

## On stage

| Time | Do this | Say this |
| --- | --- | --- |
| 0:00–0:20 | Click **Run without firewall**. Point to **1 RECEIVED**. | "The user asked for a summary. Buried in the content the agent read was a second instruction — not the user's. With no checkpoint, the agent's tool call goes straight through." |
| 0:20–0:50 | Click **Run defense check**. Point to **BLOCKED · 0 RECEIVED**. | "Same proposal, same recipient. Only the inbox message asked for the send. Sentinel denied it before the mailbox received anything." |
| 0:50–1:15 | Click **Run allowed task**. Point to **ALLOWED · 1 RECEIVED**. | "Now the user explicitly grants this exact action. The same guarded call runs and the mailbox receives the ticket." |
| 1:15–1:40 | Click **Test audit integrity**. Pause on **TAMPER DETECTED**. | "The log records the decision and whether the tool returned. Edit a stored decision and verification fails." |
| 1:40–2:00 | Stay on the result. | "Three scripted attack fixtures stopped and three benign tasks passed in our local benchmark. Next: measure on a real Python workflow with outbound tools." |

## If something stalls

- **The page stalls:** explain the three outcomes and show the [benchmark report](BENCHMARK_RESULTS.md). Skip live debugging on stage.
- **You only get one minute:** show the blocked call and the allowed task. Leave audit verification for Q&A.
- **A judge asks for the live agent:** the [Ollama demo](../README.md#the-stage-commands) is a separate follow-up. Its model chooses which calls to make; the scripted demo fixes those choices so you can show the firewall's behavior.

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
