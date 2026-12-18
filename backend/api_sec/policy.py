"""Policy schema and default synthetic sensitive file registry for API security."""

import hashlib
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _synthetic_sha256(seed: bytes) -> str:
    return hashlib.sha256(seed).hexdigest()


DEFAULT_WEIGHTS: dict[str, int] = {
    "bola_owner_mismatch": 55,
    "large_file_download": 45,
    "bulk_egress_volume": 65,
    "bulk_export_after_hours": 35,
    "no_mfa_bulk_export": 65,
    "authorized_over_query": 45,
    "payload_hash_mismatch": 85,
    "dual_approval_missing": 50,
    "ad_role_violation": 70,
    "ad_workstation_mismatch": 45,
    "ad_departed_account": 80,
    "role_download_cap": 55,
    "bola_cross_tenant": 60,
    "bola_enumeration": 40,
    "bola_sequential_ids": 35,
    "bola_403_to_200": 45,
    "fingerprint_changed": 38,
    "fingerprint_new_device": 20,
    "fingerprint_shared_device": 45,
    "sensitive_file_hash": 65,
    "sensitive_file_renamed": 25,
    "http_suspicious_endpoint": 30,
    "http_suspicious_query": 25,
    "http_scanner_ua": 20,
    "http_unsafe_method": 20,
}


class SensitiveFile(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    sha256: str = Field(max_length=128)
    name: str = Field(max_length=512)
    classification: str = Field(max_length=128)
    owner: str = Field(max_length=128)
    description: str = Field(default="", max_length=4096)

    @field_validator("sha256")
    @classmethod
    def validate_sha256(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if cleaned.startswith("sha256:"):
            cleaned = cleaned[7:].strip()
        if not _SHA256_RE.match(cleaned):
            raise ValueError("sha256 must be a 64-character hexadecimal digest")
        return cleaned

    @field_validator("name", "classification", "owner")
    @classmethod
    def validate_non_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank")
        return cleaned

    @field_validator("description")
    @classmethod
    def validate_description(cls, value: str) -> str:
        return value.strip()


# Synthetic bytes shared by the registry and the offline comparison scenarios.
ROSTER_SAMPLE = b"dtaa-synthetic-client-roster-2026"
ARCHITECTURE_SAMPLE = b"dtaa-synthetic-project-helios-arch"


def _default_sensitive_files() -> list[SensitiveFile]:
    entries = [
        (
            b"dtaa-synthetic-q4-exec-comp-2026",
            "Q4-Executive-Compensation-2026.xlsx",
            "Confidential",
            "FBA0348",
            "Synthetic DTAA executive compensation and annual bonus workbook.",
        ),
        (
            ROSTER_SAMPLE,
            "DTAA-Client-Roster-2026.csv",
            "Confidential",
            "KLH0596",
            "Synthetic DTAA enterprise client contact and contract renewal roster.",
        ),
        (
            ARCHITECTURE_SAMPLE,
            "Project-Helios-Architecture.pdf",
            "Restricted",
            "RKD0604",
            "Synthetic DTAA internal platform architecture and network blueprint.",
        ),
        (
            b"dtaa-synthetic-hr-ssn-export",
            "HR-Employee-SSN-Export.csv",
            "Restricted",
            "FBA0348",
            "Synthetic DTAA payroll and tax identifier export file.",
        ),
        (
            b"dtaa-synthetic-ma-target-valuation",
            "M-and-A-Target-Valuation.pptx",
            "Confidential",
            "TNM0961",
            "Synthetic DTAA acquisition diligence and valuation presentation.",
        ),
        (
            b"dtaa-synthetic-prod-api-keys-backup",
            "Prod-API-Keys-Backup.env",
            "Restricted",
            "RKD0604",
            "Synthetic DTAA production service credential backup file.",
        ),
    ]
    return [
        SensitiveFile(
            sha256=_synthetic_sha256(seed),
            name=name,
            classification=classification,
            owner=owner,
            description=description,
        )
        for seed, name, classification, owner, description in entries
    ]


class ApiSecPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    enabled: bool = True
    enforce_departed_block: bool = False
    large_download_bytes: int = Field(default=26214400, gt=0)
    bulk_egress_bytes: int = Field(default=104857600, gt=0)
    bulk_egress_window_seconds: int = Field(default=900, gt=0)
    after_hours_export_bytes: int = Field(default=10485760, gt=0)
    standard_download_cap_bytes: int = Field(default=26214400, gt=0)
    no_mfa_export_bytes: int = Field(default=10485760, gt=0)
    over_query_window_seconds: int = Field(default=120, gt=0)
    over_query_unique_threshold: int = Field(default=8, gt=0)

    enforcement_mode: Literal["monitor", "enforce"] = "enforce"
    enum_window_seconds: int = Field(default=60, gt=0)
    enum_unique_threshold: int = Field(default=5, ge=1)
    sequential_min_run: int = Field(default=4, ge=2)
    forbidden_burst_threshold: int = Field(default=3, ge=1)
    session_change_seconds: int = Field(default=600, gt=0)
    shared_device_seconds: int = Field(default=900, gt=0)
    verdict_thresholds: dict[str, int] = Field(
        default_factory=lambda: {"medium": 35, "high": 65}
    )
    weights: dict[str, int] = Field(default_factory=lambda: dict(DEFAULT_WEIGHTS))
    sensitive_files: list[SensitiveFile] = Field(
        default_factory=_default_sensitive_files
    )

    @model_validator(mode="after")
    def check_thresholds(self) -> "ApiSecPolicy":
        self.weights = {**DEFAULT_WEIGHTS, **self.weights}
        bands = self.verdict_thresholds
        if (
            set(bands) != {"medium", "high"}
            or not 0 < bands["medium"] < bands["high"] <= 100
        ):
            raise ValueError("Expected 0 < medium < high <= 100")
        if any(not 0 <= weight <= 100 for weight in self.weights.values()):
            raise ValueError("Signal weights must be within 0-100")
        return self
