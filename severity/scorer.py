"""Public severity scoring entrypoint."""

from __future__ import annotations

from core.config import FirewallConfig
from core.event import Event, SeverityResult
from severity.model_slot import FormulaSeverityModel, SeverityModel


def score_event(
    event: Event,
    config: FirewallConfig,
    model: SeverityModel | None = None,
) -> SeverityResult:
    """Score an Event using the configured SeverityModel (defaults to FormulaSeverityModel)."""
    active_model = model if model is not None else FormulaSeverityModel(config)
    result = active_model.score(event)
    hard_block_reasons = [
        f.reason for f in event.findings if f.hard_block and f.reason
    ]
    if hard_block_reasons:
        ordered = list(dict.fromkeys(hard_block_reasons))
        for reason in result.reasons:
            if reason not in ordered:
                ordered.append(reason)
        return result.model_copy(update={"reasons": ordered})
    return result
