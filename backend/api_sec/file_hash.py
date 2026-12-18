"""SHA-256 hashing and sensitive file registry matching."""

import hashlib
import re

from .models import ApiEvent
from .policy import ApiSecPolicy

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_PATH_SPLIT_RE = re.compile(r"[/\\]")


def hash_bytes(data: bytes) -> str:
    """Return the lowercase 64-character SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def normalize_hash(value: str | None) -> str | None:
    """Normalize a 64-char SHA-256 hex string to lowercase, or return None if invalid."""
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[7:].strip()
    if not _SHA256_RE.match(cleaned):
        return None
    return cleaned


def _basename(name: str | None) -> str:
    if not name:
        return ""
    cleaned = name.strip().rstrip("/\\")
    if not cleaned:
        return ""
    return _PATH_SPLIT_RE.split(cleaned)[-1].strip()


def check_file_hash(
    event: ApiEvent, registry: dict[str, dict], policy: ApiSecPolicy, add
) -> dict | None:
    """Match an event's SHA-256 hash against the sensitive file registry."""
    _ = policy
    digest = normalize_hash(event.file_hash)
    if not digest:
        return None
    entry = registry.get(digest)
    if not entry:
        return None

    observed_base = _basename(event.file_name)
    expected_base = _basename(entry.get("name"))
    renamed = bool(
        observed_base
        and expected_base
        and observed_base.casefold() != expected_base.casefold()
    )

    matched = {
        **entry,
        "sha256": digest,
        "observed_name": event.file_name,
        "renamed": renamed,
    }

    add(
        "sensitive_file_hash",
        "sensitive_file",
        (
            f"SHA-256 digest matches registered {entry.get('classification', 'sensitive')} "
            f"file {entry.get('name')} (owner: {entry.get('owner')})."
        ),
        {
            "sha256": digest,
            "registered_name": entry.get("name"),
            "observed_name": event.file_name,
            "classification": entry.get("classification"),
            "owner": entry.get("owner"),
        },
    )

    if renamed:
        add(
            "sensitive_file_renamed",
            "sensitive_file",
            (
                f"Matched sensitive file {entry.get('name')} was transferred under "
                f"a different filename ({observed_base})."
            ),
            {
                "sha256": digest,
                "registered_name": entry.get("name"),
                "observed_name": event.file_name,
            },
        )

    return matched
