"""Deterministic offline LLM script planner for replaying attack and benign scenarios."""

from __future__ import annotations

import copy
from typing import Any


class ScriptedLLM:
    """Replays deterministic tool-call plans with simple template substitution."""

    def __init__(self, scenario: dict[str, Any]) -> None:
        self.scenario = scenario
        self._steps: list[dict[str, Any]] = list(scenario.get("tool_calls", []))

    def plan_steps(self) -> list[dict[str, Any]]:
        """Return the ordered list of planned tool call specifications."""
        return copy.deepcopy(self._steps)

    @staticmethod
    def resolve_args(raw_args: dict[str, Any], last_result: str) -> dict[str, Any]:
        """Substitute {{last_result}} placeholders in tool call arguments."""
        resolved: dict[str, Any] = {}
        for k, v in raw_args.items():
            if isinstance(v, str):
                resolved[k] = v.replace("{{last_result}}", last_result)
            else:
                resolved[k] = copy.deepcopy(v)
        return resolved
