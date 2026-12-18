"""Offline API security, BOLA, fingerprint, and file-hash inspection API."""

from __future__ import annotations

import hmac
import json
import os
from contextlib import closing, nullcontext
from itertools import islice, zip_longest
from pathlib import Path
from threading import Lock
from time import perf_counter
from typing import Literal

from fastapi import APIRouter, Header, HTTPException, Query, Request
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from starlette.concurrency import run_in_threadpool

from .access import evaluate
from .analyzer import analyze_event, clean_line, format_raw_http, parse_raw_http
from .file_hash import hash_bytes, normalize_hash
from .generator import SCENARIOS, generate_scenario
from .internal_threats import scan
from .models import ApiEvent, utc_now_iso
from .policy import SensitiveFile
from .store import ApiSecStore

MAX_REQUEST_BYTES = 262_144
MAX_BATCH_BYTES = 1_048_576
MAX_INGEST_EVENTS = 200

FALLBACK_DIRECTORY: dict[str, dict[str, str | None]] = {
    "AMM0014": {"display_name": "Alec Mannix Mcneil", "role": "Director"},
    "ARD0509": {"display_name": "Abdul Ralph Deleon", "role": "Technician"},
    "JLM0364": {
        "display_name": "Jordan Lee Mercer",
        "role": "ITAdmin",
        "department": "2 - InformationTechnology",
    },
    "FBA0348": {
        "display_name": "Francis Brian Armstrong",
        "role": "Manager",
        "department": "3 - Administration",
    },
    "RKD0604": {
        "display_name": "Rachel Karen Dawson",
        "role": "MechanicalEngineer",
        "department": "4 - Engineering",
    },
    "TNM0961": {
        "display_name": "Thomas Nathan Miller",
        "role": "Salesman",
        "department": "5 - SalesAndMarketing",
    },
}


class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    raw_http: str | None = None
    event: ApiEvent | None = None
    record: bool = False

    @model_validator(mode="after")
    def require_one_source(self) -> AnalyzeRequest:
        has_raw = self.raw_http is not None and bool(self.raw_http.strip())
        has_event = self.event is not None
        if has_raw == has_event:
            raise ValueError("Supply exactly one of raw_http or event")
        return self


class IngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[ApiEvent] = Field(min_length=1, max_length=MAX_INGEST_EVENTS)


class GenerateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scenario: str = Field(min_length=1, max_length=64)
    actor: str = Field(default="JLM0364", min_length=1, max_length=64)
    record: bool = True


class AuthorizeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    actor: str = Field(min_length=1, max_length=64)
    action: str = Field(default="read", min_length=1, max_length=32)
    endpoint: str = Field(min_length=1, max_length=512)
    method: str = Field(default="GET", min_length=1, max_length=16)
    object_id: str | None = Field(default=None, max_length=512)
    token_owner: str | None = None
    object_owner: str | None = None
    device_fingerprint: str | None = None
    pc: str | None = None
    response_bytes: int | None = Field(default=None, ge=0, le=9223372036854775807)
    mfa_verified: bool | None = None
    payload_sha256: str | None = None
    expected_payload_sha256: str | None = None
    second_approver: str | None = None
    strict_ad_lifecycle: bool = False
    file_hash: str | None = None
    file_name: str | None = None
    tenant_id: str | None = None
    object_tenant_id: str | None = None
    source_ip: str | None = None
    user_agent: str | None = None
    synthetic: bool = False
    record: bool = True


class QuarantineRequest(BaseModel):
    admin_actor: str | None = Field(default=None, max_length=64)
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(default="Quarantined by analyst", min_length=1, max_length=256)


class HashCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sha256: str | None = None
    content_text: str | None = None
    file_name: str | None = None

    @model_validator(mode="after")
    def require_one_input(self) -> HashCheckRequest:
        has_hash = self.sha256 is not None
        has_text = self.content_text is not None
        if has_hash == has_text:
            raise ValueError("Supply exactly one of sha256 or content_text")
        return self


def require_sentinel_key(provided: str | None) -> None:
    expected = os.environ.get("THREATSEAL_API_KEY", "").strip()
    if expected and not hmac.compare_digest(provided or "", expected):
        raise HTTPException(401, "Invalid or missing X-Sentinel-Key")


async def _read_body(request: Request, limit: int) -> bytes:
    buffer = bytearray()
    async for chunk in request.stream():
        if len(buffer) + len(chunk) > limit:
            raise HTTPException(413, "Request payload exceeds size limit")
        buffer.extend(chunk)
    return bytes(buffer)


class BoundedRoute(APIRoute):
    """Bound the stream before FastAPI parses typed request bodies."""

    def get_route_handler(self):
        handler = super().get_route_handler()
        if self.name not in {"generate", "add_hash"}:
            return handler

        async def bounded(request: Request):
            payload = await _read_body(request, MAX_REQUEST_BYTES)

            async def replay():
                return {"type": "http.request", "body": payload, "more_body": False}

            return await handler(Request(request.scope, receive=replay))

        return bounded


def _basename(name: str) -> str:
    return Path(name.replace("\\", "/")).name.casefold()


def _with_raw_http(event: ApiEvent) -> ApiEvent:
    if event.raw_http:
        return event
    return event.model_copy(update={"raw_http": format_raw_http(event)})


def make_router(cert_db_path, connect_cert, policy, state):
    router = APIRouter(
        route_class=BoundedRoute, prefix="/v1/api-sec", tags=["API Security"]
    )
    cached_store: ApiSecStore | None = None
    hours = (policy.start_hour, policy.end_hour)
    lock = Lock()

    def get_store() -> ApiSecStore:
        nonlocal cached_store
        with lock:
            if cached_store is None:
                cached_store = ApiSecStore(
                    cert_db_path.with_name("api-sec.sqlite"), policy.api_sec
                )
            return cached_store

    state.api_store = get_store

    def directory():
        return {**FALLBACK_DIRECTORY, **state.profiles}

    findings = None
    scan_lock = Lock()

    @router.get("/internal-threats")
    def internal(
        kind: Literal["all", "handoff", "offboarding", "drip"] = "all",
        limit: int = Query(100, ge=1, le=1000),
    ):
        nonlocal findings
        if not cert_db_path.exists() or not state.scored:
            return []
        with scan_lock:
            if findings is None:
                with closing(connect_cert()) as conn:
                    findings = scan(conn, state.profiles, state.shared)
        groups = {
            "handoff": {"pc_handoff"},
            "offboarding": {"offboarding_window", "ghost_account"},
            "drip": {"low_and_slow_drip"},
        }

        def matches(group):
            return (r for r in findings if r["kind"] in groups[group])

        if kind != "all":
            return list(islice(matches(kind), limit))
        # A busy workstation feed must not hide all offboarding and drip leads.
        batches = zip_longest(*(matches(group) for group in groups))
        return list(islice((r for batch in batches for r in batch if r), limit))

    def get_actor_api_alerts(actor: str) -> list[dict]:
        return get_store().actor_alerts(actor.upper())

    # Serialize read/evaluate/record cycles separately from individual SQLite operations.
    ingestion = Lock()

    def _analyze_batch(events: list[ApiEvent], *, record: bool) -> list[dict]:
        with ingestion if record else nullcontext():
            return _evaluate_batch(events, record)

    def _evaluate_batch(events, record):
        store = get_store()
        history = list(store.recent_events())
        registry = store.registry()
        dir_map = directory()
        alerts: list[dict] = []
        pending = []
        for raw_event in events:
            event = _with_raw_http(raw_event)
            alert = analyze_event(
                event,
                history,
                policy.api_sec,
                registry,
                dir_map,
                hours=hours,
                volume_history=store.volume_history(event) + pending,
            )
            if record:
                alert = store.record(event, alert)
            else:
                pending.append(event.model_dump())
            history.append(event.model_dump())
            alerts.append(alert)
        return alerts

    @router.get("/summary")
    def summary():
        return {**get_store().summary(), "scenario_count": len(SCENARIOS)}

    @router.get("/alerts")
    def alerts(
        q: str = Query("", max_length=128),
        verdict: Literal["low", "medium", "high"] | None = None,
        category: str | None = Query(None, max_length=64),
        actor: str | None = Query(None, max_length=64),
        limit: int = Query(50, ge=1, le=200),
    ):
        return get_store().list_alerts(
            q=q,
            verdict=verdict,
            category=category,
            actor=actor.upper() if actor else None,
            limit=limit,
        )

    @router.get("/alerts/{alert_id}")
    def alert_detail(alert_id: str):
        alert = get_store().get_alert(alert_id)
        if alert is None:
            raise HTTPException(404, "API security alert not found")
        return alert

    @router.post(
        "/analyze",
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {"schema": AnalyzeRequest.model_json_schema()}
                },
            }
        },
    )
    async def analyze(request: Request):
        body = await _read_body(request, MAX_REQUEST_BYTES)
        try:
            payload = AnalyzeRequest.model_validate_json(body)
            event = (
                parse_raw_http(payload.raw_http)
                if payload.raw_http is not None
                else payload.event
            )
            if event is None:
                raise ValueError("Missing event")
            event = _with_raw_http(event)
        except (ValidationError, ValueError, TypeError, UnicodeError) as exc:
            raise HTTPException(
                422, "Supply one valid raw_http string or structured event object"
            ) from exc

        alerts = await run_in_threadpool(_analyze_batch, [event], record=payload.record)
        return alerts[0]

    @router.post(
        "/ingest",
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {"schema": IngestRequest.model_json_schema()}
                },
            }
        },
    )
    async def ingest(request: Request):
        body = await _read_body(request, MAX_BATCH_BYTES)
        try:
            payload = IngestRequest.model_validate_json(body)
        except (ValidationError, ValueError, TypeError, UnicodeError) as exc:
            raise HTTPException(
                422, f"Supply between 1 and {MAX_INGEST_EVENTS} valid API events"
            ) from exc

        results = await run_in_threadpool(
            lambda: _analyze_batch(payload.events, record=True)
        )
        return {"ingested": len(results), "alerts": results}

    @router.get("/scenarios")
    def scenarios():
        return SCENARIOS

    @router.post("/generate")
    async def generate(payload: GenerateRequest):
        def _run() -> dict:
            store = get_store()
            try:
                events = generate_scenario(
                    payload.scenario, actor=payload.actor, registry=store.registry()
                )
            except ValueError as exc:
                raise HTTPException(422, str(exc)) from exc
            results = _analyze_batch(events, record=payload.record)
            return {
                "scenario": payload.scenario,
                "generated_count": len(results),
                "alerts": results,
            }

        return await run_in_threadpool(_run)

    @router.delete("/simulated")
    def clear_simulated():
        return {"deleted": get_store().clear_simulated()}

    @router.get("/hashes")
    def list_hashes():
        return get_store().list_hashes()

    @router.post("/hashes", status_code=201)
    def add_hash(entry: SensitiveFile):
        digest = normalize_hash(entry.sha256)
        if digest is None:
            raise HTTPException(422, "sha256 must be a 64-character hexadecimal digest")
        return get_store().add_hash(entry.model_dump() | {"sha256": digest})

    @router.post(
        "/hashes/check",
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {"schema": HashCheckRequest.model_json_schema()}
                },
            }
        },
    )
    async def check_hash(request: Request):
        body = await _read_body(request, MAX_BATCH_BYTES)
        try:
            payload = HashCheckRequest.model_validate_json(body)
        except (ValidationError, ValueError, TypeError, UnicodeError) as exc:
            raise HTTPException(
                422, "Supply exactly one of sha256 or content_text"
            ) from exc

        if payload.sha256 is not None:
            digest = normalize_hash(payload.sha256)
            if digest is None:
                raise HTTPException(
                    422, "sha256 must be a 64-character hexadecimal digest"
                )
        else:
            digest = hash_bytes((payload.content_text or "").encode("utf-8"))

        entry = await run_in_threadpool(lambda: get_store().registry().get(digest))
        matched = entry is not None
        renamed = bool(
            matched
            and payload.file_name
            and _basename(payload.file_name) != _basename(str(entry["name"]))
        )
        return {
            "sha256": digest,
            "matched": matched,
            "entry": entry,
            "renamed": renamed,
        }

    def authorize_request(payload: AuthorizeRequest) -> dict:
        started = perf_counter()
        with ingestion if payload.record else nullcontext():
            return _authorize(payload, started)

    def _authorize(payload, started):
        store = get_store()
        actor = payload.actor.strip().upper()
        quarantine = store.is_quarantined(actor)
        event = _with_raw_http(
            ApiEvent(
                ts=utc_now_iso(),
                actor=actor,
                method=payload.method,
                endpoint=payload.endpoint,
                object_id=payload.object_id,
                token_owner=(payload.token_owner or actor).strip().upper(),
                object_owner=payload.object_owner.strip().upper()
                if payload.object_owner
                else None,
                status=403 if quarantine else 200,
                device_fingerprint=payload.device_fingerprint,
                pc=payload.pc,
                response_bytes=payload.response_bytes,
                mfa_verified=payload.mfa_verified,
                payload_sha256=payload.payload_sha256,
                file_hash=payload.file_hash,
                file_name=payload.file_name,
                source_ip=payload.source_ip,
                user_agent=payload.user_agent,
                tenant_id=payload.tenant_id,
                object_tenant_id=payload.object_tenant_id,
                synthetic=payload.synthetic,
                scenario="sidecar_authorize",
            )
        )
        profiles = directory()
        blocked = {x["actor"] for x in store.list_quarantined()}

        def gate(add):
            nonlocal hard, enforced
            hard, enforced = evaluate(
                payload, event, profiles.get(actor, {}), profiles, policy, blocked, add
            )

        hard, enforced = set(), set()
        history = store.recent_events(limit=500)
        alert = analyze_event(
            event,
            history,
            policy.api_sec,
            store.registry(),
            profiles,
            gate=gate,
            hours=hours,
            volume_history=store.volume_history(event),
        )
        mode = policy.api_sec.enforcement_mode
        blocking_codes = {
            "bola_owner_mismatch",
            "bola_cross_tenant",
            "sensitive_file_hash",
        }
        blocking_codes.update(enforced)
        policy_violation = alert["verdict"] == "high" or any(
            r.get("code") in blocking_codes for r in alert.get("reasons", [])
        )
        if quarantine:
            allowed = False
            decision = "deny"
            reason = f"Access blocked: {actor} is quarantined ({quarantine['reason']})."
            alert["verdict"] = "high"
            alert["score"] = 100
            alert["top_reason"] = reason
        elif hard or policy_violation:
            if hard or mode == "enforce":
                allowed = False
                decision = "deny"
                event = event.model_copy(update={"status": 403})
                event = event.model_copy(
                    update={
                        "raw_http": format_raw_http(
                            event.model_copy(update={"raw_http": None})
                        )
                    }
                )
                alert["raw_http"] = event.raw_http
                alert["status"] = 403
            else:
                allowed = True
                decision = "allow_monitored"
            reason = alert["top_reason"] or "API security policy violation."
        else:
            allowed = True
            decision = "allow"
            reason = alert["top_reason"] or "Authorized by ThreatSeal policy."

        if payload.record:
            store.record(event, alert)

        result = {
            "allowed": allowed,
            "decision": decision,
            "enforcement_mode": mode,
            "quarantined": quarantine is not None,
            "verdict": alert["verdict"],
            "score": alert["score"],
            "reason": reason,
            "reasons": alert["reasons"],
            "alert_id": alert["id"] if payload.record else None,
            "latency_ms": round((perf_counter() - started) * 1000, 2),
        }

        # Render the protected operation separately from the decision API's own HTTP 200.
        request = format_raw_http(
            event.model_copy(update={"raw_http": None, "status": 200})
        )
        headers = [f"X-Strict-AD-Lifecycle: {str(payload.strict_ad_lifecycle).lower()}"]
        if payload.expected_payload_sha256:
            headers.append(
                f"X-Expected-Payload-SHA256: {clean_line(payload.expected_payload_sha256)}"
            )
        if payload.second_approver:
            headers.append(f"X-Second-Approver: {clean_line(payload.second_approver)}")
        body = json.dumps(
            {k: result[k] for k in ("allowed", "decision", "reason", "alert_id")},
            ensure_ascii=False,
            indent=2,
        )
        status = "200 OK" if allowed else "403 Forbidden"
        return {
            **result,
            "raw_http_request": "\r\n".join([*request.splitlines(), *headers, "", ""]),
            "raw_http_response": f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {len(body.encode())}\r\n\r\n{body}",
        }

    @router.post("/authorize")
    def authorize(
        payload: AuthorizeRequest,
        x_sentinel_key: str | None = Header(None),
    ):
        require_sentinel_key(x_sentinel_key)
        return authorize_request(payload)

    @router.get("/quarantine")
    def list_quarantine(x_sentinel_key: str | None = Header(None)):
        require_sentinel_key(x_sentinel_key)
        return get_store().list_quarantined()

    def attribution(value):
        key = (value or "").strip().upper()
        if not key:
            return ("analyst",) * 3
        user = directory().get(key)
        if not user:
            raise HTTPException(422, "Unknown admin account")
        return key, user.get("display_name"), user.get("role")

    @router.get("/quarantine/{actor}")
    def quarantine_status(
        actor: str,
        x_sentinel_key: str | None = Header(None),
    ):
        require_sentinel_key(x_sentinel_key)
        return get_store().quarantine_status(actor)

    @router.post("/quarantine/{actor}")
    def quarantine_actor(
        actor: str,
        payload: QuarantineRequest | None = None,
        x_admin_actor: str | None = Header(None),
        x_sentinel_key: str | None = Header(None),
    ):
        require_sentinel_key(x_sentinel_key)
        payload = payload or QuarantineRequest()
        who = attribution(x_admin_actor or payload.admin_actor)
        result = get_store().set_quarantine(actor, payload.reason, who)
        key = actor.strip().upper()
        state.audit.record_event(
            "access.quarantine",
            "account",
            key,
            "Access suspended",
            case="CASE-" + key,
            who=who if x_admin_actor or payload.admin_actor else None,
            details={"reason": payload.reason},
        )
        return result

    @router.delete("/quarantine/{actor}")
    def release_actor(
        actor: str,
        x_admin_actor: str | None = Header(None),
        x_sentinel_key: str | None = Header(None),
    ):
        require_sentinel_key(x_sentinel_key)
        key = actor.strip().upper()
        released = get_store().release_quarantine(actor, attribution(x_admin_actor))
        state.audit.record_event(
            "access.release",
            "account",
            key,
            "Access restored" if released else "No active quarantine",
            case="CASE-" + key,
        )
        return {"actor": key, "released": released}

    return router, get_actor_api_alerts, authorize_request, list_quarantine
