"""Offline phishing inspection API and an in-memory CERT queue."""

import json
from contextlib import closing
from functools import cache
from pathlib import Path
from threading import Lock
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import ValidationError

from .adapter import Catalog, scan
from .lookalike import compare, normalize
from .parse import EmailInput, domain, parse_email
from .score import score_email

SAMPLES = json.loads(Path(__file__).with_name("samples.json").read_text())
MAX_REQUEST_BYTES = 1_100_000
PreviewFields = (
    "id",
    "source",
    "synthetic",
    "ts",
    "sender",
    "display_name",
    "recipients_preview",
    "subject",
    "score",
    "raw_score",
    "verdict",
    "top_reason",
    "categories",
    "auth_status",
    "ad_status",
    "linked_actor",
    "target_actor",
    "suspected_actor",
)


def preview(flag):
    return {
        **{key: flag[key] for key in PreviewFields},
        "duplicate_count": flag.get("duplicate_count", 1),
        "suspected_actor_name": flag.get("suspected_actor_name"),
    }


def dedupe_cert(items):
    representatives = {}
    for item in sorted(items, key=lambda flag: (-flag["raw_score"], flag["id"])):
        key = item["id"]
        if item["source"] == "cert":
            key = (
                item["sender"],
                item["workstation"],
                item["ts"][:10],
                item["top_reason"],
            )
        if key not in representatives:
            representatives[key] = {**item, "duplicate_count": 1}
        else:
            representatives[key]["duplicate_count"] += 1
    return list(representatives.values())


def make_router(path, connect, policy, profiles=dict):
    router = APIRouter(prefix="/v1/email", tags=["Phishing"])
    cached = None
    lock = Lock()

    def catalog():
        nonlocal cached
        with lock:
            if cached is None:
                if path.exists():
                    with closing(connect()) as conn:
                        cached = Catalog(conn, policy, profiles())
                else:
                    cached = Catalog(None, policy)
            return cached

    def get_actor_email_alerts(actor):
        if actor is None:
            return catalog().flags
        return [preview(flag) for flag in catalog().get_actor_email_alerts(actor)]

    def directory_with_fallback():
        return {
            "FBA0348": {"display_name": "Francis Brian Armstrong", "role": "Manager"},
            **catalog().directory,
        }

    @cache
    def demos():
        directory = directory_with_fallback()
        return tuple(score_sample(sample, directory) for sample in SAMPLES)

    def score_sample(sample, directory):
        payload = EmailInput.model_validate(
            sample.get("payload") or {"raw_eml": sample["raw_eml"]}
        )
        return {
            **score_email(parse_email(payload), policy, directory),
            "id": sample["id"],
            "source": "synthetic",
            "synthetic": True,
        }

    @router.get("/flags")
    def flags(
        q: str = Query("", max_length=128),
        source: Literal["all", "cert", "synthetic"] = "all",
        category: Literal[
            "impersonation", "lookalike", "auth_header", "lure_content", "behavioral"
        ]
        | None = None,
        min_score: int = Query(0, ge=0, le=100),
        limit: int = Query(50, ge=1, le=200),
        dedupe: bool = True,
    ):
        items = list(catalog().flags) if source != "synthetic" else []
        if source != "cert":
            items.extend(demos())
        query = q.casefold().strip()
        filtered = [
            flag
            for flag in sorted(items, key=lambda f: (-f["raw_score"], f["id"]))
            if flag["score"] >= min_score
            and (category is None or category in flag["categories"])
            and query
            in " ".join(
                str(flag.get(key) or "")
                for key in (
                    "id",
                    "sender",
                    "display_name",
                    "subject",
                    "top_reason",
                    "recipients_preview",
                )
            ).casefold()
        ]
        return [
            preview(flag)
            for flag in (dedupe_cert(filtered) if dedupe else filtered)[:limit]
        ]

    @router.get("/samples")
    def samples():
        return SAMPLES

    @router.post(
        "/analyze",
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {"schema": EmailInput.model_json_schema()}
                },
            }
        },
    )
    async def analyze(request: Request):
        buffer = bytearray()
        async for chunk in request.stream():
            if len(buffer) + len(chunk) > MAX_REQUEST_BYTES:
                raise HTTPException(413, "Email payload exceeds size limit")
            buffer.extend(chunk)
        from starlette.concurrency import run_in_threadpool

        def parse():
            return parse_email(EmailInput.model_validate_json(buffer))

        try:
            parsed = await run_in_threadpool(parse)
        except (
            ValidationError,
            ValueError,
            TypeError,
            UnicodeError,
            RecursionError,
        ) as exc:
            raise HTTPException(
                422, "Supply one valid raw_eml string or structured email object"
            ) from exc
        return await run_in_threadpool(
            lambda: score_email(parsed, policy, directory_with_fallback())
        )

    @router.get("/sender/{address}")
    def sender(address: str):
        cat = catalog()
        actor = address.upper()
        # CERT stores account IDs, not sender addresses. Do not infer mailboxes.
        hostname = domain(address)
        is_account = "@" not in address
        actor_flags = (
            [flag for flag in cat.flags if flag["sender"] == actor]
            if is_account
            else []
        )
        total, first, last = 0, None, None
        if is_account and path.exists():
            with closing(connect()) as conn:
                sources = ["events"]
                if any(row[1] == "aux" for row in conn.execute("pragma database_list")):
                    sources.append("aux.context")
                for table in sources:
                    n, lo, hi = conn.execute(
                        f"select count(*),min(ts),max(ts) from {table} where actor=? and source='email'",
                        (actor,),
                    ).fetchone()
                    total += n
                    first = min(filter(None, (first, lo)), default=None)
                    last = max(filter(None, (last, hi)), default=None)
        return {
            "address": address,
            "domain": normalize(hostname) or None,
            "lookalikes": compare(
                hostname,
                policy.internal
                + policy.competitors
                + policy.phishing.protected_domains,
                policy.phishing.lookalike_max_distance,
            ),
            "total_events_in_db": total,
            "first_seen": first,
            "last_seen": last,
            "flagged_count": len(actor_flags),
            "sample_flags": [preview(flag) for flag in actor_flags[:5]],
            "lookup_basis": "cert_account_id"
            if is_account
            else "address_not_stored_in_cert",
        }

    @router.get("/{email_id}")
    def detail(email_id: str):
        for flag in [*catalog().flags, *demos()]:
            if flag["id"] == email_id:
                return flag
        if path.exists():
            with closing(connect()) as conn:
                item = scan(conn, policy, catalog().directory, email_id)
                if item:
                    return item
        raise HTTPException(404, "Email flag not found")

    return router, get_actor_email_alerts
