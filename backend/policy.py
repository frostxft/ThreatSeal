from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .api_sec.policy import ApiSecPolicy
from .phishing.policy import PhishingPolicy

Tag = Literal["job", "leak", "hacking", "cloud"]


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)
    version: str = Field(min_length=1)
    internal: list[str] = Field(min_length=1)
    competitors: list[str]
    domains: dict[Tag, list[str]]
    keywords: dict[Tag, list[str]]
    start_hour: int = Field(ge=0, lt=24)
    end_hour: int = Field(gt=0, le=24)
    baseline_days: int = Field(gt=0)
    minimum_days: int = Field(gt=0)
    campaign_days: int = Field(gt=0, le=60)
    z_clip: float = Field(gt=0)
    floor: float = Field(gt=0)
    weights: dict[str, float]
    phishing: PhishingPolicy = Field(default_factory=PhishingPolicy)
    api_sec: ApiSecPolicy = Field(default_factory=ApiSecPolicy)

    @model_validator(mode="after")
    def validate_ranges(self):
        if self.start_hour >= self.end_hour or self.minimum_days > self.baseline_days:
            raise ValueError("Invalid time window")
        if (
            set(self.weights) != {f"S{i}" for i in range(5)}
            or min(self.weights.values()) < 0
        ):
            raise ValueError("Invalid stage weights")
        return self


POLICY = Policy.model_validate(
    yaml.safe_load((Path(__file__).resolve().parents[1] / "policy.yaml").read_text())
)
