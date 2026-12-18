"""Synthetic HTTP/API traffic generator for ThreatSeal API security testing."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta

from .analyzer import format_raw_http
from .models import ApiEvent
from .policy import ARCHITECTURE_SAMPLE, ROSTER_SAMPLE, ApiSecPolicy

SCENARIOS: list[dict[str, str]] = [
    {
        "id": "large_download_exposure",
        "title": "Large export and split downloads",
        "description": "Three small reads, a 48 MB export and three 40 MB downloads.",
        "expected_verdict": "high",
    },
    {
        "id": "snowflake_no_mfa_export",
        "title": "Warehouse export without MFA",
        "description": "A new device requests a 60 MB export without verified MFA.",
        "expected_verdict": "high",
    },
    {
        "id": "roster_renamed",
        "title": "Client roster · same SHA-256, different name",
        "description": "Compare the protected roster with a copy named Meeting-Notes.csv.",
        "expected_verdict": "high",
    },
    {
        "id": "blueprint_renamed",
        "title": "Restricted blueprint · different extension",
        "description": (
            "Compare a protected PDF with the same bytes named Holiday-Photo.jpg. "
            "Only the filename changes."
        ),
        "expected_verdict": "high",
    },
    {
        "id": "roster_edited",
        "title": "Client roster · same name, different SHA-256",
        "description": (
            "Compare the registered sample with an edited copy. "
            "The filename alone cannot establish a hash match."
        ),
        "expected_verdict": "high",
    },
    {
        "id": "benign_browsing",
        "title": "Benign workspace browsing",
        "description": "Normal employee reading their own files on their usual device.",
        "expected_verdict": "low",
    },
    {
        "id": "bola_enumeration",
        "title": "BOLA contract enumeration",
        "description": (
            "Authenticated user scraping /api/v1/contracts/1001..1007 "
            "owned by coworkers."
        ),
        "expected_verdict": "high",
    },
    {
        "id": "bola_403_bypass",
        "title": "BOLA 403-to-200 bypass",
        "description": (
            "User hits four 403 Forbidden responses on /api/v1/hr/salaries/201..204, "
            "then gets 200 OK on 205."
        ),
        "expected_verdict": "high",
    },
    {
        "id": "fingerprint_hijack",
        "title": "Session fingerprint hijack",
        "description": (
            "Same actor/token switches from usual workstation fingerprint to an "
            "unseen device 2 minutes later and hits /api/v1/export/all."
        ),
        "expected_verdict": "high",
    },
    {
        "id": "sensitive_file_exfil",
        "title": "Renamed sensitive file exfiltration",
        "description": (
            "User downloads a renamed file 7ESLQOMY.zip whose SHA-256 matches "
            "the first registered sensitive file."
        ),
        "expected_verdict": "high",
    },
    {
        "id": "full_attack_chain",
        "title": "Full API attack chain",
        "description": (
            "Combined fingerprint switch, 403-to-200 BOLA probe, and renamed "
            "sensitive file download."
        ),
        "expected_verdict": "high",
    },
]

_SCENARIO_IDS = {item["id"] for item in SCENARIOS}
_COWORKERS = ("FBA0348", "RKD0604", "TNM0961", "JLM0364", "KLH0596")
_USUAL_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)
_UNSEEN_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/124.0.0.0 Safari/537.36"
)
_FALLBACK_HASH = hashlib.sha256(b"dtaa-synthetic-fallback-sensitive-file").hexdigest()


def _parse_base_ts(base_ts: str | None) -> datetime:
    if base_ts is None:
        return datetime.now(UTC).replace(microsecond=0)
    parsed = datetime.fromisoformat(base_ts)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _coworkers_for(actor: str) -> list[str]:
    return [member for member in _COWORKERS if member != actor] or ["OTHER01"]


def _first_sensitive_entry(registry: dict[str, dict] | None) -> tuple[str, str | None]:
    if registry:
        sha, entry = next(iter(registry.items()))
        return str(entry.get("sha256") or sha), entry.get("owner")
    defaults = ApiSecPolicy().sensitive_files
    if defaults:
        return defaults[0].sha256, defaults[0].owner
    return _FALLBACK_HASH, None


def _make_event(
    *,
    scenario: str,
    ts: datetime,
    actor: str,
    method: str = "GET",
    endpoint: str,
    object_id: str | None = None,
    object_owner: str | None = None,
    status: int = 200,
    device_fingerprint: str,
    source_ip: str = "10.24.12.18",
    user_agent: str = _USUAL_UA,
    response_bytes: int | None = None,
    mfa_verified: bool | None = None,
    file_hash: str | None = None,
    file_name: str | None = None,
) -> ApiEvent:
    event = ApiEvent(
        ts=_iso(ts),
        actor=actor,
        method=method,
        endpoint=endpoint,
        object_id=object_id,
        token_owner=actor,
        object_owner=object_owner,
        status=status,
        device_fingerprint=device_fingerprint,
        response_bytes=response_bytes,
        mfa_verified=mfa_verified,
        file_hash=file_hash,
        file_name=file_name,
        source_ip=source_ip,
        user_agent=user_agent,
        tenant_id="dtaa",
        object_tenant_id="dtaa",
        synthetic=True,
        scenario=scenario,
    )
    return event.model_copy(update={"raw_http": format_raw_http(event)})


def generate_scenario(
    scenario: str,
    actor: str = "JLM0364",
    registry: dict[str, dict] | None = None,
    base_ts: str | None = None,
) -> list[ApiEvent]:
    """Generate a chronological list of synthetic API events for a scenario."""
    if scenario not in _SCENARIO_IDS:
        raise ValueError(f"Unknown scenario: {scenario}")

    normalized_actor = actor.strip().upper() or "JLM0364"
    start = _parse_base_ts(base_ts)
    usual_fp = f"fp-{normalized_actor.lower()}-ws01"
    peers = _coworkers_for(normalized_actor)
    events: list[ApiEvent] = []

    if scenario in {"large_download_exposure", "snowflake_no_mfa_export"}:
        warehouse = scenario == "snowflake_no_mfa_export"
        steps = [("workspace/profile", 1024)]
        if warehouse:
            steps.append(("export/warehouse-dump", 60 * 1048576))
        else:
            steps.extend(
                [
                    ("workspace/notes", 2048),
                    ("workspace/team", 4096),
                    ("export/customers.csv", 48 * 1048576),
                ]
            )
            steps.extend((f"files/archive-{i}.zip", 40 * 1048576) for i in range(1, 4))
        for index, (path, size) in enumerate(steps):
            switched = warehouse and index > 0
            events.append(
                _make_event(
                    scenario=scenario,
                    ts=start + timedelta(seconds=45 * index),
                    actor=normalized_actor,
                    endpoint="/api/v1/" + path,
                    device_fingerprint="fp-new-warehouse" if switched else usual_fp,
                    response_bytes=size,
                    mfa_verified=not switched,
                )
            )
        return events

    if scenario in {"roster_renamed", "blueprint_renamed", "roster_edited"}:
        sample = (
            ARCHITECTURE_SAMPLE if scenario == "blueprint_renamed" else ROSTER_SAMPLE
        )
        digest = hashlib.sha256(sample).hexdigest()
        if registry is None:
            registry = {
                item.sha256: item.model_dump()
                for item in ApiSecPolicy().sensitive_files
            }
        entry = registry.get(digest)
        if not entry:
            raise ValueError(
                "The required synthetic file is missing from the registry."
            )
        original = entry["name"]
        edited = scenario == "roster_edited"
        alias = {
            "roster_renamed": "Meeting-Notes.csv",
            "blueprint_renamed": "Holiday-Photo.jpg",
            "roster_edited": original,
        }[scenario]
        if not edited and original.casefold() == alias.casefold():
            alias = "Copy-" + alias
        copy = sample + b" (edited)" if edited else sample
        if edited and hashlib.sha256(copy).hexdigest() in registry:
            raise ValueError(
                "The edited sample is also registered. Choose another comparison."
            )
        for index, (name, content) in enumerate(((original, sample), (alias, copy))):
            events.append(
                _make_event(
                    scenario=scenario,
                    ts=start + timedelta(seconds=index),
                    actor=normalized_actor,
                    endpoint=f"/api/v1/workspace/files/sample-{index}",
                    object_id=f"sample-{index}",
                    object_owner=normalized_actor,
                    device_fingerprint=usual_fp,
                    file_hash=hashlib.sha256(content).hexdigest(),
                    file_name=name,
                )
            )
    elif scenario == "benign_browsing":
        items = (
            ("note-alpha", "/api/v1/workspace/notes/note-alpha"),
            ("brief-q3", "/api/v1/workspace/docs/brief-q3"),
            ("memo-team", "/api/v1/workspace/docs/memo-team"),
        )
        for idx, (oid, endpoint) in enumerate(items):
            events.append(
                _make_event(
                    scenario=scenario,
                    ts=start + timedelta(seconds=idx * 45),
                    actor=normalized_actor,
                    endpoint=endpoint,
                    object_id=oid,
                    object_owner=normalized_actor,
                    device_fingerprint=usual_fp,
                )
            )
    elif scenario == "bola_enumeration":
        for idx, num in enumerate(range(1001, 1008)):
            oid = str(num)
            events.append(
                _make_event(
                    scenario=scenario,
                    ts=start + timedelta(seconds=idx * 2),
                    actor=normalized_actor,
                    endpoint=f"/api/v1/contracts/{oid}",
                    object_id=oid,
                    object_owner=peers[idx % len(peers)],
                    device_fingerprint=usual_fp,
                )
            )
    elif scenario == "bola_403_bypass":
        for idx, num in enumerate(range(201, 206)):
            oid = str(num)
            events.append(
                _make_event(
                    scenario=scenario,
                    ts=start + timedelta(seconds=idx * 3),
                    actor=normalized_actor,
                    endpoint=f"/api/v1/hr/salaries/{oid}",
                    object_id=oid,
                    object_owner=peers[idx % len(peers)],
                    status=200 if num == 205 else 403,
                    device_fingerprint=usual_fp,
                )
            )
    elif scenario == "fingerprint_hijack":
        events.append(
            _make_event(
                scenario=scenario,
                ts=start,
                actor=normalized_actor,
                endpoint="/api/v1/workspace/profile",
                object_id="profile",
                object_owner=normalized_actor,
                device_fingerprint=usual_fp,
            )
        )
        events.append(
            _make_event(
                scenario=scenario,
                ts=start + timedelta(seconds=120),
                actor=normalized_actor,
                endpoint="/api/v1/export/all",
                object_id="all",
                object_owner=None,
                device_fingerprint="fp-unseen-9f4c2a1e",
                source_ip="198.51.100.77",
                user_agent=_UNSEEN_UA,
            )
        )
    elif scenario == "sensitive_file_exfil":
        sha, owner = _first_sensitive_entry(registry)
        events.append(
            _make_event(
                scenario=scenario,
                ts=start,
                actor=normalized_actor,
                endpoint="/api/v1/files/download/7ESLQOMY.zip",
                object_id="7ESLQOMY.zip",
                object_owner=owner or peers[0],
                device_fingerprint=usual_fp,
                file_hash=sha,
                file_name="7ESLQOMY.zip",
            )
        )
    elif scenario == "full_attack_chain":
        hijack_fp = "fp-unseen-7b2e8d44"
        hijack_ip = "198.51.100.88"
        events.append(
            _make_event(
                scenario=scenario,
                ts=start,
                actor=normalized_actor,
                endpoint="/api/v1/workspace/profile",
                object_id="profile",
                object_owner=normalized_actor,
                device_fingerprint=usual_fp,
            )
        )
        for idx, num in enumerate(range(301, 306)):
            oid = str(num)
            events.append(
                _make_event(
                    scenario=scenario,
                    ts=start + timedelta(seconds=90 + idx * 3),
                    actor=normalized_actor,
                    endpoint=f"/api/v1/hr/salaries/{oid}",
                    object_id=oid,
                    object_owner=peers[idx % len(peers)],
                    status=200 if num == 305 else 403,
                    device_fingerprint=hijack_fp,
                    source_ip=hijack_ip,
                    user_agent=_UNSEEN_UA,
                )
            )
        sha, owner = _first_sensitive_entry(registry)
        events.append(
            _make_event(
                scenario=scenario,
                ts=start + timedelta(seconds=120),
                actor=normalized_actor,
                endpoint="/api/v1/files/download/7ESLQOMY.zip",
                object_id="7ESLQOMY.zip",
                object_owner=owner or peers[0],
                device_fingerprint=hijack_fp,
                source_ip=hijack_ip,
                user_agent=_UNSEEN_UA,
                file_hash=sha,
                file_name="7ESLQOMY.zip",
            )
        )

    return events


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Send synthetic API security events to ThreatSeal."
    )
    parser.add_argument(
        "--scenario",
        default="full_attack_chain",
        choices=[item["id"] for item in SCENARIOS],
        help="Scenario to generate (default: full_attack_chain).",
    )
    parser.add_argument(
        "--actor",
        default="JLM0364",
        help="Actor account ID (default: JLM0364).",
    )
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8080",
        help="ThreatSeal base URL (default: http://127.0.0.1:8080).",
    )
    args = parser.parse_args(argv)

    events = generate_scenario(args.scenario, actor=args.actor)
    body = json.dumps({"events": [event.model_dump() for event in events]}).encode(
        "utf-8"
    )
    endpoint = f"{args.url.rstrip('/')}/v1/api-sec/ingest"
    request = urllib.request.Request(
        endpoint,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        print(f"HTTP {exc.code} from {endpoint}: {detail}", file=sys.stderr)
        return 1
    except urllib.error.URLError as exc:
        print(f"Failed to reach {endpoint}: {exc.reason}", file=sys.stderr)
        return 1

    alerts = result.get("alerts", [])
    counts = {"high": 0, "medium": 0, "low": 0}
    for alert in alerts:
        verdict = alert.get("verdict")
        if verdict in counts:
            counts[verdict] += 1
    print(
        f"Scenario {args.scenario} ({args.actor.upper()}): "
        f"ingested {result.get('ingested', len(events))} event(s) -> "
        f"high={counts['high']} medium={counts['medium']} low={counts['low']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
