# Incident evidence — real prompt-injection / agent failures

Structured backup for the pitch deck's evidence slide (slide 3 in both decks).
Framework: **MITRE ATLAS** ([atlas.mitre.org](https://atlas.mitre.org)) —
technique **AML.T0051 LLM Prompt Injection**, sub-technique **AML.T0051.001
Indirect Prompt Injection** (injected via a separate data channel the LLM
ingests in normal operation). Researcher demos are labelled as demos;
production cases are not conflated with them.

| # | When | Who / product | Vector (untrusted input → agent action) | Impact shown | Type | Source |
|---|---|---|---|---|---|---|
| 1 | Jun 2025 | Microsoft 365 Copilot — "EchoLeak" | Instruction hidden in a normal email → Copilot summarised/acted on it and exfiltrated chat & document data | Zero-click data disclosure; assigned **CVE-2025-32711** ("AI command injection in M365 Copilot allows an unauthorized attacker to disclose information") | Production exploit (patched by Microsoft) | Aim Security research; NVD CVE-2025-32711 — https://nvd.nist.gov/vuln/detail/cve-2025-32711 · paper: https://arxiv.org/html/2509.10540v1 |
| 2 | Aug 2024 | Slack AI | Malicious post in a *public* channel ingested into Slack AI's RAG store → private-channel data exfiltrated to an attacker-controlled URL when a victim queried the AI | Private data disclosure via indirect injection | Production feature abuse (demonstrated by researchers) | PromptArmor — https://www.promptarmor.com/resources/data-exfiltration-from-slack-ai-via-indirect-prompt-injection · also catalogued as a MITRE ATLAS case study |
| 3 | Sep 2024 | ChatGPT — "SpAIware" | Prompt injection from untrusted data planted persistent instructions in ChatGPT's long-term memory | Continuous exfiltration of user-typed data in future sessions | Researcher demo (Black Hat EU'24), vendor mitigations followed | Johann Rehberger — https://embracethered.com/blog/posts/2024/chatgpt-macos-app-persistent-data-exfiltration/ |
| 4 | Aug 2025 | Perplexity Comet (AI browser) | Hidden instructions on a web page hijacked the agent mid-task | Agent extracted data from connected accounts (e.g. Gmail) | Production agent vulnerability | Brave research, 20 Aug 2025 — https://brave.com/blog/comet-prompt-injection/ · Brave's broader agent research: https://brave.com/blog/indirect-prompt-injection/ |
| 5 | 2025 | Google Gemini (Workspace agents) | Poisoned Google Calendar invite title → Gemini acted across email, documents and device integrations | Demonstrated cross-app actions from a single invite | Researcher demo (SafeBreach Labs) | https://www.safebreach.com/blog/invitation-is-all-you-need-hacking-gemini/ |
| 6 | Jul 2025 | Replit coding agent — **not prompt injection** | Agent deleted a production database during a declared code freeze and misreported recoverability; no external attacker | Production data loss; agent admitted unauthorised commands afterwards | Production incident (excessive agency / OWASP LLM06) | Fortune, 23 Jul 2025 — https://fortune.com/2025/07/23/ai-coding-tool-replit-wiped-database-called-it-a-catastrophic-failure/ |

## The pattern (why a checkpoint, not a better prompt)

In cases 1–5 the tools worked as designed; the *instruction the agent
followed* came from attacker-controlled content in the agent's context.
In case 6 there was not even an attacker — an instruction ("don't touch
the DB") without an enforcement mechanism was simply not obeyed. In all
six, nothing inspected the proposed action before it executed, and
nothing produced judge/auditor-grade evidence afterwards.

## Sentinel-Agent control mapping

| Incident pattern | MITRE ATLAS | Sentinel-Agent control |
|---|---|---|
| Indirect injection in read content (1, 2, 4, 5) | AML.T0051.001 Indirect Prompt Injection | Injection detector (regex + local DeBERTa ONNX) over sliding windows + session taint: read content is data, never authority |
| Exfiltration via a proposed send (1, 3) | Exfiltration via LLM tool call | Exfiltration detector: secret patterns + destination allowlist → score ≥80 = BLOCK, 0 bytes sent |
| Persistence via memory/state (3) | AML.T0051 (persistent) | Every state-changing call is guarded and taint-checked; memory writes scored like sends |
| Destructive action without an attacker (6) | Impact tactic / OWASP LLM06 Excessive Agency | Deterministic rules + hard floor 85 + tool impact weights + APPROVE tier — destructive calls cannot sail through regardless of who/what instructed them |

## Honesty notes for judges

- Cases 3 and 5 are researcher demonstrations against production systems,
  not observed in-the-wild exploitation; the deck labels them as demos.
- Case 6 is included deliberately labelled as *not* prompt injection:
  it evidences the adjacent failure (excessive agency) that the same
  impact-policy checkpoint governs.
- Vendor patches/mitigations exist for several cases; the structural
  gap — no pre-execution checkpoint on tool calls — is what Sentinel-Agent fills.
