"""Typed YAML configuration loader and validator for Sentinel-Agent."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field, model_validator


class ThresholdsConfig(BaseModel):
    """Score thresholds mapping 0..100 severity scores to policy decisions."""

    allow_max: int = Field(..., ge=0, le=100)
    redact_max: int = Field(..., ge=0, le=100)
    approve_max: int = Field(..., ge=0, le=100)
    block_min: int = Field(..., ge=0, le=100)

    @model_validator(mode="after")
    def validate_contiguous(self) -> "ThresholdsConfig":
        if not (self.allow_max < self.redact_max < self.approve_max < self.block_min):
            raise ValueError("Thresholds must be strictly increasing.")
        if self.block_min != self.approve_max + 1:
            raise ValueError("block_min must equal approve_max + 1.")
        return self


class WeightsConfig(BaseModel):
    """Normalized feature weights for the severity scoring formula."""

    action_impact: float = Field(..., ge=0.0, le=1.0)
    data_sensitivity: float = Field(..., ge=0.0, le=1.0)
    destination_risk: float = Field(..., ge=0.0, le=1.0)
    manipulation_evidence: float = Field(..., ge=0.0, le=1.0)

    @model_validator(mode="after")
    def validate_sum(self) -> "WeightsConfig":
        total = (
            self.action_impact
            + self.data_sensitivity
            + self.destination_risk
            + self.manipulation_evidence
        )
        if abs(total - 1.0) > 1e-6:
            raise ValueError(f"Weights must sum to 1.0, got {total}")
        return self


class FirewallConfig(BaseModel):
    """Top-level configuration object loaded from policy YAML."""

    thresholds: ThresholdsConfig
    weights: WeightsConfig
    hard_floor_score: int = Field(85, ge=0, le=100)
    allowed_domains: list[str] = Field(default_factory=list)
    allowed_emails: list[str] = Field(default_factory=list)
    tool_impacts: dict[str, float] = Field(default_factory=dict)
    secret_paths: list[str] = Field(default_factory=list)
    denied_tools: list[str] = Field(default_factory=list)


def load_config(path: str | Path = "policy/default.yaml") -> FirewallConfig:
    """Load and validate a FirewallConfig from a YAML file path."""
    config_path = Path(path)
    if not config_path.is_file():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    return FirewallConfig.model_validate(raw)
