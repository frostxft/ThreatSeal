from pydantic import BaseModel, ConfigDict, Field, model_validator


class PhishingPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    service_mailboxes: list[str] = Field(default_factory=list)
    enabled: bool = False
    protected_domains: list[str] = Field(default_factory=list)
    brand_keywords: list[str] = Field(default_factory=list)
    vip_roles: list[str] = Field(default_factory=list)
    free_webmail: list[str] = Field(default_factory=list)
    shorteners: list[str] = Field(default_factory=list)
    risky_extensions: list[str] = Field(default_factory=list)
    lookalike_max_distance: int = Field(default=2, ge=0, le=2)
    urgency_keywords: list[str] = Field(default_factory=list)
    credential_keywords: list[str] = Field(default_factory=list)
    financial_keywords: list[str] = Field(default_factory=list)
    weights: dict[str, int] = Field(default_factory=dict)
    verdict_thresholds: dict[str, int] = Field(
        default_factory=lambda: {"medium": 35, "high": 65}
    )

    @model_validator(mode="after")
    def check_thresholds(self):
        bands = self.verdict_thresholds
        if (
            set(bands) != {"medium", "high"}
            or not 0 < bands["medium"] < bands["high"] <= 100
        ):
            raise ValueError("Expected 0 < medium < high <= 100")
        if any(not 0 <= weight <= 100 for weight in self.weights.values()):
            raise ValueError("Signal weights must be within 0–100")
        if any(
            not item.strip()
            for items in (
                self.protected_domains,
                self.brand_keywords,
                self.vip_roles,
                self.free_webmail,
                self.shorteners,
                self.risky_extensions,
                self.urgency_keywords,
                self.credential_keywords,
                self.financial_keywords,
            )
            for item in items
        ):
            raise ValueError("Phishing policy entries cannot be blank")
        return self
