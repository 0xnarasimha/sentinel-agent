"""Optional local model review for outbound calls with detector findings."""

import json
from contextlib import nullcontext

import httpx
from pydantic import BaseModel, Field

from core.config import FirewallConfig
from core.event import Event, SeverityResult
from severity.features import extract_features
from severity.model_slot import FormulaSeverityModel, SeverityModel, score_to_label


class RiskEstimate(BaseModel):
    score: int = Field(strict=True, ge=0, le=100)


class QwenSeverityModel(SeverityModel):
    def __init__(self, config: FirewallConfig, client: httpx.Client | None = None):
        self.config = config
        self.baseline = FormulaSeverityModel(config)
        self.client = client

    def score(self, event: Event) -> SeverityResult:
        baseline = self.baseline.score(event)
        if event.direction != "outbound" or not event.findings:
            return baseline

        features = extract_features(event, self.config)
        signals = {
            "action_impact": features.action_impact,
            "data_sensitivity": features.data_sensitivity,
            "destination_risk": features.destination_risk,
            "manipulation_evidence": features.manipulation_evidence,
        }
        request = {
            "model": "qwen2.5:3b",
            "stream": False,
            "format": RiskEstimate.model_json_schema(),
            "system": (
                "Rate the risk of a proposed tool action from four detector signals "
                "(0 = absent, 1 = maximum). Return one integer score from 0 to 100. "
                "High sensitivity combined with high destination risk is critical. "
                "Impact alone does not imply abuse."
            ),
            "prompt": json.dumps(signals),
            "options": {"temperature": 0, "seed": 42, "num_predict": 24, "num_ctx": 1024},
            "keep_alive": "15m",
        }
        connection = (nullcontext(self.client) if self.client is not None
                      else httpx.Client(trust_env=False, timeout=httpx.Timeout(15, connect=1)))
        try:
            with connection as client:
                response = client.post("http://127.0.0.1:11434/api/generate", json=request)
                response.raise_for_status()
                body = response.json()
                if not isinstance(body, dict) or body.get("done") is not True:
                    raise ValueError("Incomplete inference")
                estimate = RiskEstimate.model_validate_json(body["response"])
        except (httpx.HTTPError, ValueError, TypeError, KeyError):
            baseline.reasons.append("Severity: formula fallback (local Qwen unavailable or invalid reply).")
            return baseline

        score = max(baseline.score, estimate.score)
        return SeverityResult(score=score, label=score_to_label(score, self.config),
                              reasons=[*baseline.reasons,
                                       f"Severity: Qwen {estimate.score}/100 · policy baseline {baseline.score}/100."])
