# Authorization and Evidence Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use checkbox syntax for tracking.

**Goal:** Demonstrate that a trusted caller can authorize a specific action and that the same action is refused without that authorization.

**Architecture:** Bind permissions at the Python tool adapter. Enforce denials in the pipeline before optional severity inference. Hash decision metadata and related lifecycle events without storing tool inputs or outputs.

**Tech Stack:** Python, Pydantic, SQLite, FastAPI, vanilla JavaScript, pytest.

**Spec:** The judge review, the approved follow-up, and the supplied Sentinel Agent Firewall feature-and-flow reference. Keep the MCP proxy labeled as planned.

## Global Constraints

Keep existing tool decorators compatible. Keep the judge replay offline with an in-memory mailbox. Preserve verification of existing audit databases. Keep model inference out of authorization.

## Review Focus

- A forbidden action remains blocked regardless of the configured scoring threshold.
- A grant covers the exact proposed action; it never overrides an explicit denial.
- Raw tool data stays outside new stored audit records.
- Approval is terminal, attributed, and verifiable; execution evidence links back to the decision.
- The demo compares identical proposals; benchmark modes are explicit.

### 1. Enforce the decision at the tool boundary

- [x] Add and run tests for a hard denial and for the same exact no-op call with and without a trusted grant.
- [x] Add optional `allowed_calls` to `FirewallAdapter`; a missing exact match creates a hard finding. In `score_event` and `decide`, resolve hard findings independently of optional models.
- [x] Run policy and adapter tests.

### 2. Protect audit evidence

- [x] Add and run tests for payload minimization, final approval records, and linking execution to the original decision.
- [x] Store metadata only for new records, verify linked approval records and their cached status, and link result or error records from the adapter.
- [x] Run audit, adapter, and dashboard tests.

### 3. Show the difference and report measured scope

- [x] Add and run the judge API test for identical proposals with distinct authorization; test explicit benchmark mode selection.
- [x] Update the replay, stage script, and benchmark reporting. Reuse one synthetic proposal and observe the actual mock mailbox state.
- [x] Run the full suite, review the diff, and rerun the benchmark.

The independent review prompted a follow-up: retain taint checks for granted calls, require approved destinations for scoped egress, validate audit payloads and outcome links, and measure scoped authorization separately from score-based fixtures.
