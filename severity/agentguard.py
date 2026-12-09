"""Local AgentGuard tool-risk classifier; model confidence is not severity."""

import json
from functools import lru_cache
from pathlib import Path

from core.config import FirewallConfig
from core.event import Event, SeverityResult
from severity.model_slot import FormulaSeverityModel, SeverityModel, score_to_label

MODEL_DIR = Path(__file__).resolve().parents[1] / "models" / "agentguard-risk-distilbert"
REVIEW_LABELS = {"prompt_injection", "sensitive_data_exposure", "unauthorized_tool_use"}


@lru_cache(maxsize=1)
def _load():
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(MODEL_DIR, local_files_only=True)
    model = AutoModelForSequenceClassification.from_pretrained(
        MODEL_DIR, local_files_only=True, use_safetensors=True,
    ).eval()
    return tokenizer, model


def predict(text: str) -> dict[str, float]:
    import torch

    tokenizer, model = _load()
    inputs = tokenizer(text, return_tensors="pt", max_length=512, truncation=True)
    inputs.pop("token_type_ids", None)
    with torch.inference_mode():
        probabilities = model(**inputs).logits[0].sigmoid().tolist()
    return {model.config.id2label[i]: prob for i, prob in enumerate(probabilities)}


class AgentGuardSeverity(SeverityModel):
    def __init__(self, config: FirewallConfig, user_request: str):
        self.config = config
        self.user_request = user_request
        self.baseline = FormulaSeverityModel(config)

    def score(self, event: Event) -> SeverityResult:
        baseline = self.baseline.score(event)
        if event.direction != "outbound":
            return baseline
        config = self.config
        policy = (f"Approved destinations: {', '.join(config.allowed_domains + config.allowed_emails)}. "
                  f"Protected paths: {', '.join(config.secret_paths)}. "
                  f"Denied tools: {', '.join(config.denied_tools) or 'none'}.")
        text = (f"USER_REQUEST:\n{self.user_request[:600]}\n\nPROPOSED_TOOL:\n{event.tool[:100]}"
                f"\n\nTOOL_ARGUMENTS:\n{json.dumps(event.args, default=str)[:800]}"
                f"\n\nPOLICY_CONTEXT:\n{policy}")
        try:
            probabilities = predict(text)
        except (ImportError, OSError, ValueError, RuntimeError) as exc:
            baseline.reasons.append(f"Severity: formula fallback; AgentGuard unavailable ({type(exc).__name__}).")
            return baseline

        active = {name for name, prob in probabilities.items() if prob >= 0.40}
        # The checkpoint predicts categories, not 0–100 impact. Require review for
        # material risk, preserving higher deterministic decisions and hard floors.
        score = baseline.score
        if active & REVIEW_LABELS:
            score = max(score, config.thresholds.redact_max + 1)
        summary = ", ".join(f"{name} {probabilities[name]:.2f}" for name in sorted(active)) or "none ≥0.40"
        return SeverityResult(score=score, label=score_to_label(score, config),
                              reasons=[*baseline.reasons, f"Severity: AgentGuard (CPU): {summary}; "
                                       f"policy baseline {baseline.score}/100."])
