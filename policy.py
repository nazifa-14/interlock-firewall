"""Policy loader and session context models for Interlock."""
from __future__ import annotations

from pathlib import Path
from typing import Literal, Optional

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_validator,
)


class PolicyError(Exception):
    """Raised when the policy file is missing, invalid, or fails validation."""


class DefaultsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdict: Literal["deny", "needs_approval"]
    approval_timeout_seconds: StrictInt = Field(gt=0)
    on_timeout: Literal["deny", "needs_approval"]
    on_judge_error: Literal["deny", "needs_approval"]


class RiskThresholds(BaseModel):
    model_config = ConfigDict(extra="forbid")

    auto_max: StrictInt = Field(ge=0, le=100)
    approval_max: StrictInt = Field(ge=0, le=100)


class InjectionThresholds(BaseModel):
    model_config = ConfigDict(extra="forbid")

    llm_invoke_min: float = Field(ge=0.0, le=1.0)
    warn_min: float = Field(ge=0.0, le=1.0)
    quarantine_min: float = Field(ge=0.0, le=1.0)

    @field_validator("llm_invoke_min", "warn_min", "quarantine_min", mode="before")
    @classmethod
    def _reject_bool_or_non_number(cls, value: object) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("Injection threshold must be a number")
        return float(value)


class ThresholdsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    risk: RiskThresholds
    irreversible_risk_auto_max: StrictInt = Field(ge=0, le=100)
    injection: InjectionThresholds

    @model_validator(mode="after")
    def _validate_ordering(self) -> ThresholdsConfig:
        if not (self.risk.auto_max < self.risk.approval_max):
            raise ValueError("thresholds.risk.auto_max must be < thresholds.risk.approval_max")
        if not (self.irreversible_risk_auto_max <= self.risk.auto_max):
            raise ValueError(
                "thresholds.irreversible_risk_auto_max must be <= thresholds.risk.auto_max"
            )
        if not (
            self.injection.llm_invoke_min
            < self.injection.warn_min
            < self.injection.quarantine_min
        ):
            raise ValueError(
                "thresholds.injection must satisfy llm_invoke_min < warn_min < quarantine_min"
            )
        return self


class CircuitBreakerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_blocked_calls_per_session: StrictInt = Field(ge=1)


class RiskWeights(BaseModel):
    model_config = ConfigDict(extra="forbid")

    irreversible: StrictInt = Field(ge=0)
    sensitivity_high: StrictInt = Field(ge=0)
    sensitivity_medium: StrictInt = Field(ge=0)
    new_external_domain: StrictInt = Field(ge=0)
    recipients_over_baseline: StrictInt = Field(ge=0)
    args_anomaly: StrictInt = Field(ge=0)
    session_injection_flag: StrictInt = Field(ge=0)


class ToolConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allow: StrictBool
    reversible: StrictBool = False
    sensitivity: Optional[Literal["low", "medium", "high"]] = None
    path_allow: Optional[list[StrictStr]] = None
    path_deny: Optional[list[StrictStr]] = None
    snapshot_before: StrictBool = False
    max_recipients: Optional[StrictInt] = Field(default=None, ge=0)
    internal_domains: Optional[list[StrictStr]] = None
    external_recipients: Optional[Literal["allow", "needs_approval", "deny"]] = None


class AgentConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tools: dict[StrictStr, ToolConfig]


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: StrictStr
    defaults: DefaultsConfig
    thresholds: ThresholdsConfig
    circuit_breaker: CircuitBreakerConfig
    risk_weights: RiskWeights
    agents: dict[StrictStr, AgentConfig]
    roles: dict[StrictStr, list[StrictStr]]


class SessionContext(BaseModel):
    session_id: StrictStr
    known_domains: set[StrictStr] = Field(default_factory=set)
    baseline_recipient_count: StrictInt = 1
    injection_flagged: StrictBool = False
    blocked_count: StrictInt = 0


def load_policy(path: str | Path) -> Policy:
    """Load and strictly validate a policy YAML file. Raises PolicyError on any failure."""
    policy_path = Path(path)
    try:
        raw_text = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"Failed to read policy file {policy_path}: {exc}") from exc

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"Invalid YAML in policy file {policy_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise PolicyError(f"Policy file {policy_path} must contain a top-level mapping")

    try:
        return Policy.model_validate(data)
    except ValidationError as exc:
        raise PolicyError(f"Policy validation failed for {policy_path}: {exc}") from exc
