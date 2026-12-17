"""Offline API security, BOLA, fingerprint, and file-hash inspection API."""

from __future__ import annotations

from contextlib import closing
from pathlib import Path
from threading import Lock
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from starlette.concurrency import run_in_threadpool

from backend.presentation import identities

from .analyzer import analyze_event, format_raw_http, parse_raw_http
from .file_hash import hash_bytes, normalize_hash
from .generator import SCENARIOS, generate_scenario
from .models import ApiEvent
from .policy import SensitiveFile
from .store import ApiSecStore

MAX_REQUEST_BYTES = 262_144
MAX_BATCH_BYTES = 1_048_576
MAX_INGEST_EVENTS = 200

FALLBACK_DIRECTORY: dict[str, dict[str, str | None]] = {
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


async def _read_body(request: Request, limit: int) -> bytes:
    buffer = bytearray()
    async for chunk in request.stream():
        if len(buffer) + len(chunk) > limit:
            raise HTTPException(413, "Request payload exceeds size limit")
        buffer.extend(chunk)
    return bytes(buffer)


def _basename(name: str) -> str:
    return Path(name.replace("\\", "/")).name.casefold()


def _with_raw_http(event: ApiEvent) -> ApiEvent:
    if event.raw_http:
        return event
    return event.model_copy(update={"raw_http": format_raw_http(event)})


def make_router(cert_db_path, connect_cert, policy):
    router = APIRouter(prefix="/v1/api-sec", tags=["API Security"])
    cached_store: ApiSecStore | None = None
    cached_directory: dict[str, dict] | None = None
    lock = Lock()

    def get_store() -> ApiSecStore:
        nonlocal cached_store
        with lock:
            if cached_store is None:
                cached_store = ApiSecStore(
                    cert_db_path.with_name("api-sec.sqlite"), policy.api_sec
                )
            return cached_store

    def directory() -> dict[str, dict]:
        nonlocal cached_directory
        with lock:
            if cached_directory is None:
                loaded: dict[str, dict] = {}
                if cert_db_path.exists():
                    with closing(connect_cert()) as conn:
                        loaded = identities(conn)
                cached_directory = {**FALLBACK_DIRECTORY, **loaded}
            return cached_directory

    def get_actor_api_alerts(actor: str) -> list[dict]:
        return get_store().actor_alerts(actor.upper())

    def _analyze_batch(events: list[ApiEvent], *, record: bool) -> list[dict]:
        store = get_store()
        history = list(store.recent_events())
        registry = store.registry()
        dir_map = directory()
        alerts: list[dict] = []
        for raw_event in events:
            event = _with_raw_http(raw_event)
            alert = analyze_event(event, history, policy.api_sec, registry, dir_map)
            if record:
                alert = store.record(event, alert)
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

        def _run() -> dict:
            store = get_store()
            alert = analyze_event(
                event,
                store.recent_events(),
                policy.api_sec,
                store.registry(),
                directory(),
            )
            if payload.record:
                return store.record(event, alert)
            return alert

        return await run_in_threadpool(_run)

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

        entry = get_store().registry().get(digest)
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

    return router, get_actor_api_alerts
