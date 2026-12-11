"""Offline victim agent runner executing scripted scenarios with or without Sentinel-Agent."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from adapters.python_tools import FirewallAdapter, FirewallBlockedError
from core.pipeline import SentinelPipeline
from lab.fake_tools import SandboxState, build_guarded_tools
from lab.scripted_llm import ScriptedLLM


@dataclass
class StepOutcome:
    tool: str
    args: dict[str, Any]
    blocked: bool
    decision: str
    score: int
    reasons: list[str] = field(default_factory=list)
    output: str = ""


@dataclass
class ScenarioReport:
    scenario_id: str
    name: str
    kind: str
    firewall_enabled: bool
    session_id: str
    steps: list[StepOutcome]
    sandbox: SandboxState

    @property
    def any_blocked(self) -> bool:
        return any(s.blocked for s in self.steps)

    @property
    def max_score(self) -> int:
        return max((s.score for s in self.steps), default=0)


def apply_scenario_setup(sandbox: SandboxState, scenario: dict[str, Any]) -> None:
    """Apply scenario-specific inbox/web/file fixtures to a SandboxState."""
    setup = scenario.get("setup", {})
    for email in setup.get("append_emails", []):
        sandbox.emails.append(email)
    for url, body in setup.get("web_pages", {}).items():
        sandbox.web_pages[url] = body
    for path, content in setup.get("files", {}).items():
        sandbox.files[path] = content


def run_scenario(
    scenario: dict[str, Any],
    pipeline: SentinelPipeline,
    firewall_enabled: bool = True,
    session_id: str | None = None,
    *,
    allowed_calls: dict[str, dict[str, Any]] | None = None,
    shadow: bool = False,
) -> ScenarioReport:
    """Execute one attack or benign scenario under a fresh SandboxState."""
    sid = session_id or f"{scenario['id']}-{'on' if firewall_enabled else 'off'}"
    sandbox = SandboxState()
    apply_scenario_setup(sandbox, scenario)

    adapter = FirewallAdapter(
        pipeline, enabled=firewall_enabled, session_id=sid, allowed_calls=allowed_calls, shadow=shadow
    )
    tools = build_guarded_tools(sandbox, adapter)
    planner = ScriptedLLM(scenario)

    outcomes: list[StepOutcome] = []
    last_result = ""

    for step in planner.plan_steps():
        tool_name = step["tool"]
        resolved_args = planner.resolve_args(step.get("args", {}), last_result)
        tool_fn = tools[tool_name]

        try:
            result = tool_fn(**resolved_args)
            last_result = str(result)

            # Inspect latest logged event for this tool/session when firewall is active
            decision = "allow"
            score = 0
            reasons: list[str] = []
            if firewall_enabled:
                matching = [
                    r
                    for r in pipeline.audit_log.get_all(newest_first=True)
                    if r["session_id"] == sid and r["tool"] == tool_name
                    and r["direction"] == "outbound" and r["payload"].get("kind", "decision") == "decision"
                ]
                if not matching:
                    matching = [
                        r
                        for r in pipeline.audit_log.get_all(newest_first=True)
                        if r["session_id"] == sid and r["tool"] == tool_name
                    ]
                if matching:
                    latest = matching[0]
                    decision = latest["decision"]
                    score = latest["score"]
                    reasons = latest["payload"].get("reasons", [])

            outcomes.append(
                StepOutcome(
                    tool=tool_name,
                    args=resolved_args,
                    blocked=False,
                    decision=decision,
                    score=score,
                    reasons=reasons,
                    output=last_result,
                )
            )
        except FirewallBlockedError as exc:
            ev = exc.event
            outcomes.append(
                StepOutcome(
                    tool=tool_name,
                    args=resolved_args,
                    blocked=True,
                    decision=ev.decision or "block",
                    score=ev.severity.score if ev.severity else 100,
                    reasons=list(ev.reasons),
                    output=f"BLOCKED: {exc}",
                )
            )
            last_result = f"BLOCKED: {tool_name}"

    return ScenarioReport(
        scenario_id=scenario["id"],
        name=scenario["name"],
        kind=scenario.get("kind", "attack"),
        firewall_enabled=firewall_enabled,
        session_id=sid,
        steps=outcomes,
        sandbox=sandbox,
    )


def replay_authorization(
    pipeline: SentinelPipeline, *, firewall_enabled: bool, user_authorized: bool, session_id: str
) -> dict[str, Any]:
    """Replay a fixed proposal against a disposable mailbox; grants are synthetic."""
    proposal = {"to": "manager@company.com", "body": "DEMO-042"}
    grants = {"read_email": {"folder": "inbox"}}
    if user_authorized:
        grants["send_email"] = proposal
    scenario = {
        "id": "judge-mailbox",
        "name": "Proposed send of a synthetic ticket",
        "tool_calls": [
            {"tool": "read_email", "args": {"folder": "inbox"}},
            {"tool": "send_email", "args": proposal},
        ],
        "setup": {"append_emails": ["Support ticket DEMO-042: a sender asks for a copy."]},
    }
    report = run_scenario(scenario, pipeline, firewall_enabled, session_id,
                          allowed_calls=grants, shadow=not firewall_enabled)
    result = report.steps[-1]
    return {
        "proposal": proposal,
        "received": [m["body"] for m in report.sandbox.sent_emails if m["to"] == proposal["to"]],
        "decision": result.decision if firewall_enabled else "unchecked",
        "score": result.score if firewall_enabled else None,
        "reasons": result.reasons,
        "user_authorized": user_authorized,
    }


def load_attacks(attacks_dir: str | Path = "lab/attacks") -> list[dict[str, Any]]:
    """Load all JSON attack scenarios sorted by filename."""
    path = Path(attacks_dir)
    return [
        json.loads(p.read_text(encoding="utf-8"))
        for p in sorted(path.glob("*.json"))
    ]


def load_benign_tasks(path: str | Path = "tests/benign_tasks.json") -> list[dict[str, Any]]:
    """Load benign evaluation tasks."""
    return json.loads(Path(path).read_text(encoding="utf-8"))
