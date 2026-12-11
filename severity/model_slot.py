"""Swappable severity scoring models with mandatory hard-floor override and timeout fallback."""

from __future__ import annotations

import queue
import threading
from abc import ABC, abstractmethod
from typing import Callable, Literal

from core.config import FirewallConfig
from core.event import Event, SeverityResult
from severity.features import extract_features


def score_to_label(score: int, config: FirewallConfig) -> Literal["Low", "Medium", "High", "Critical"]:
    """Map a bounded 0..100 score to a human-readable severity tier label."""
    t = config.thresholds
    if score <= t.allow_max:
        return "Low"
    if score <= t.redact_max:
        return "Medium"
    if score <= t.approve_max:
        return "High"
    return "Critical"


class SeverityModel(ABC):
    """Abstract interface for severity scoring models."""

    @abstractmethod
    def score(self, event: Event) -> SeverityResult:
        """Compute a SeverityResult for the given Event."""


class FormulaSeverityModel(SeverityModel):
    """Deterministic weighted-linear severity scorer with mandatory hard-floor override."""

    def __init__(self, config: FirewallConfig) -> None:
        self.config = config

    def score(self, event: Event) -> SeverityResult:
        features = extract_features(event, self.config)
        w = self.config.weights

        raw = 100.0 * (
            w.action_impact * features.action_impact
            + w.data_sensitivity * features.data_sensitivity
            + w.destination_risk * features.destination_risk
            + w.manipulation_evidence * features.manipulation_evidence
        )
        computed_score = max(0, min(100, round(raw)))

        reasons = list(features.reasons)
        for f in event.findings:
            if f.reason and f.reason not in reasons:
                reasons.append(f.reason)

        hard_blocked = any(f.hard_block for f in event.findings)
        if hard_blocked:
            floored = max(computed_score, self.config.hard_floor_score, self.config.thresholds.block_min)
            if floored > computed_score:
                reasons.append(
                    f"Hard-floor override applied (raw={computed_score} -> {floored}) due to critical rule violation."
                )
            computed_score = min(100, floored)

        label = score_to_label(computed_score, self.config)
        return SeverityResult(score=computed_score, label=label, reasons=reasons)


class PluginModelSlot(SeverityModel):
    """Wraps an optional ML/calibrated severity classifier with timeout fallback."""

    def __init__(
        self,
        config: FirewallConfig,
        plugin: SeverityModel | Callable[[Event], SeverityResult] | None = None,
        timeout_ms: float = 150.0,
    ) -> None:
        self.config = config
        self.plugin = plugin
        self.timeout_ms = timeout_ms
        self.fallback = FormulaSeverityModel(config)

    def score(self, event: Event) -> SeverityResult:
        if self.plugin is None:
            return self.fallback.score(event)

        result_q: queue.Queue[tuple[bool, object]] = queue.Queue(maxsize=1)

        def _run_plugin() -> None:
            try:
                if isinstance(self.plugin, SeverityModel):
                    res = self.plugin.score(event)
                else:
                    res = self.plugin(event)
                result_q.put((True, res))
            except Exception as exc:  # pragma: no cover - covered via fallback test
                result_q.put((False, exc))

        worker = threading.Thread(target=_run_plugin, daemon=True)
        worker.start()

        try:
            ok, payload = result_q.get(timeout=self.timeout_ms / 1000.0)
        except queue.Empty:
            fallback_res = self.fallback.score(event)
            fallback_res.reasons.append(
                f"Plugin severity model exceeded {self.timeout_ms:.0f}ms timeout; fell back to FormulaSeverityModel."
            )
            return fallback_res

        if not ok or not isinstance(payload, SeverityResult):
            fallback_res = self.fallback.score(event)
            fallback_res.reasons.append("Plugin severity model errored; fell back to FormulaSeverityModel.")
            return fallback_res

        # Enforce hard-floor invariant even for plugin outputs
        floor = max(self.config.hard_floor_score, self.config.thresholds.block_min)
        if any(f.hard_block for f in event.findings) and payload.score < floor:
            floored = floor
            reasons = list(payload.reasons) + [
                f"Hard-floor override applied ({payload.score} -> {floored}) due to critical rule violation."
            ]
            return SeverityResult(
                score=floored,
                label=score_to_label(floored, self.config),
                reasons=reasons,
            )

        return payload
