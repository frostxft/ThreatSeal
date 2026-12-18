"""Pydantic event schema and timestamp helpers for API security analysis."""

import posixpath
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


def canonical_target(endpoint: str) -> tuple[str, str]:
    """Decode each component once without rewriting the recorded request."""
    path, _, query = endpoint.partition("?")
    if path.lower().startswith(("http://", "https://")):
        path = path.partition("://")[2].partition("/")[2]
    return posixpath.normpath("/" + unquote(path).lstrip("/")), unquote(query)


def parse_ts(value: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a timezone-aware UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp must be a non-empty ISO-8601 string")
    parsed = datetime.fromisoformat(value.strip())
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted with a trailing Z."""
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def event_field(item: Any, key: str) -> Any:
    """Read a field from either a dict history row or an ApiEvent instance."""
    if isinstance(item, dict):
        return item.get(key)
    return getattr(item, key, None)


class ApiEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    id: str = Field(default_factory=lambda: uuid4().hex[:16], min_length=1)
    ts: str
    actor: str = Field(min_length=1)
    method: str = "GET"
    endpoint: str = Field(min_length=1)
    object_id: str | None = Field(default=None, max_length=512)
    token_owner: str | None = None
    object_owner: str | None = None
    status: int = Field(default=200, ge=100, le=599)
    device_fingerprint: str | None = None
    pc: str | None = None
    response_bytes: int | None = Field(default=None, ge=0, le=9223372036854775807)
    mfa_verified: bool | None = None
    payload_sha256: str | None = None
    file_hash: str | None = None
    file_name: str | None = None
    source_ip: str | None = None
    user_agent: str | None = None
    tenant_id: str | None = None
    object_tenant_id: str | None = None
    raw_http: str | None = None
    synthetic: bool = True
    scenario: str | None = None

    @field_validator("ts")
    @classmethod
    def validate_ts(cls, value: str) -> str:
        try:
            return parse_ts(value).isoformat().replace("+00:00", "Z")
        except OverflowError as exc:
            raise ValueError("Timestamp outside UTC range") from exc

    @field_validator("method")
    @classmethod
    def normalize_method(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if not cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError("HTTP method must be a non-empty token")
        return cleaned

    @field_validator("actor", "endpoint")
    @classmethod
    def strip_required(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank")
        return cleaned
