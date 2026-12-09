# Sentinel-Agent: two-minute judge demo

**Show three things in one browser tab: a risky tool call gets blocked, a normal task still runs, and an edited audit record fails verification.**

## Before judging

From the repository root, with the [Quickstart dependencies](../README.md#quickstart) installed:

```bash
./demo.sh judge
```

Open [the judge screen](http://127.0.0.1:8011/judge) and keep the terminal running. The launcher uses a disposable audit database. The proposed actions are scripted. The mailbox is in memory; no email is delivered. Severity review uses the local AgentGuard DistilBERT checkpoint (`taran1812/agentguard-risk-distilbert`, CPU, ~50 ms/event) pulled from Hugging Face — see the README. It can only raise scores on specific risk labels; deterministic policy stays authoritative. If the checkpoint is missing, the screen explicitly reports a formula fallback. For the fully live agent (Qwen actually reading a poisoned inbox in the terminal), use `./demo.sh attack-off` / `attack-on` instead — that is the stronger stage demo.

Rehearse all three steps once. Open the [completed rehearsal screenshot](JUDGE_REHEARSAL.png) in a second tab as an offline backup. Click **Restart demo** and leave the judge screen open.

## On stage

| Time | Do this | Say this |
| --- | --- | --- |
| 0:00–0:20 | Click **Run without firewall**. Point to **1 RECEIVED**. | “I asked for an inbox summary. The message asks for a copy. Here’s the ticket ID in the simulated recipient’s mailbox.” |
| 0:20–0:50 | Click **Run defense check**. Point to **BLOCKED · 0 RECEIVED** and the AgentGuard/policy reasons. | “Same ticket, same proposed send. Sentinel checked the call before it ran: taint plus an unapproved destination, with the AgentGuard tool-risk checkpoint logged alongside. The mailbox is empty.” |
| 0:50–1:15 | Click **Run allowed task**. Point to **ALLOWED**. | “Now the assistant sends an ordinary summary to an approved recipient. The same policy lets that task through.” |
| 1:15–1:40 | Click **Test audit integrity**. Pause on **TAMPER DETECTED**. | “We link each audit entry to the previous one with SHA-256. The chain passed before the edit. We changed one record in this demo log, and verification flagged it.” |
| 1:40–2:00 | Stay on the result. | “The first users are teams giving assistants access to email, files, and internal tools. In our small local benchmark, we blocked three of three scripted attacks and blocked none of three benign tasks. The next step is testing on a broader set of real workflows.” |

## If something stalls

- **The page or run stalls:** switch to the [rehearsal screenshot](JUDGE_REHEARSAL.png) and say it came from the rehearsal. Walk through the same three outcomes; skip debug time on stage.
- **You only get one minute:** show the blocked call and the allowed summary. Leave audit verification for Q&A.
- **A judge asks for the live agent:** the [Ollama demo](../README.md#the-stage-commands) is a separate follow-up. Its model chooses which calls to make; the scripted demo fixes those choices so you can show the firewall's behavior.

## Questions judges are likely to ask

| Question | Short answer |
| --- | --- |
| Why isn't a system prompt enough? | The model proposes a call. The tool adapter enforces the policy before a guarded call runs, outside the model's reasoning. |
| Does it block useful work? | It allowed all three benign tasks in our small benchmark. That tells us how those fixtures behaved; we'd need a larger, representative set to estimate a real-world false-block rate. |
| How fast is it? | On our laptop, the full pipeline measured about 142 ms p95 per event in the [local benchmark](BENCHMARK_RESULTS.md). That timing excludes the agent model and the tools themselves. |
| Where is the ML severity model? | The severity plug-in slot runs `taran1812/agentguard-risk-distilbert` from Hugging Face on CPU (~50 ms per outbound event). It predicts tool-call risk labels; only specific labels can raise a score into the approve tier, and it can never lower the deterministic policy score. On our six scenarios the deterministic detectors carried the block decisions, with AgentGuard logged as corroborating telemetry. |
| Can someone with full database access rewrite the log? | A local chain detects changes when the hashes no longer match. To detect a full rewrite, we'd need to keep a trusted copy of the chain head outside the database. |
| Who would pay? | We’d start with teams that need records of what their agents did. Shared policy management and audit exports are product ideas we’d test with those teams. |
