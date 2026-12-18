import json
import os
import re
import sqlite3
from contextlib import asynccontextmanager, closing
from datetime import date, timedelta

from fastapi import FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import cases as investigation
from .api_sec.router import AuthorizeRequest, require_sentinel_key
from .api_sec.router import make_router as make_api_sec_router
from .audit.router import identity
from .audit.router import make_router as audit_router
from .audit.store import Ledger, client
from .comms.router import make_router as make_comms_router
from .comms.store import Store
from .detector import index
from .directory import load_directory, register_directory
from .exports import ChainError, append_export, digest, read_chain, verify_bytes
from .importer import DB, ROOT
from .phishing.router import make_router
from .policy import POLICY
from .presentation import describe_events, identities, person
from .vault.router import register_vault


class DashboardFiles(StaticFiles):
    """Revalidate the entry page and its module graph together on each visit."""

    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        if path in {".", ""} or path.endswith((".html", ".css", ".js")):
            response.headers["Cache-Control"] = "no-cache"
        return response


def create_app(path=DB):
    path = path.resolve()
    context_path = path.with_name("context.sqlite")

    @asynccontextmanager
    async def lifespan(app):
        app.state.profiles = {}
        app.state.shared = set()
        app.state.ranking = {}
        app.state.directory = {}
        app.state.has_owners = False
        app.state.scored = False
        if path.exists():
            with closing(connect()) as c:
                app.state.directory = identities(c)
                app.state.has_owners = investigation.table_exists(c, "owners")
                app.state.scored = investigation.table_exists(c, "scores")
                app.state.ranking = (
                    investigation.ranked_cases(c) if app.state.scored else {}
                )
                app.state.profiles, app.state.shared = load_directory(
                    c, app.state.ranking
                )
                for actor, case in app.state.ranking.items():
                    case.update(person(app.state.directory, actor))
                app.state.cases = {} if app.state.scored else index(c)
                app.state.summary = json.loads(
                    c.execute("select data from manifest").fetchone()[0]
                )
                app.state.summary.update(
                    dict(
                        c.execute(
                            "select count(*) events,count(distinct actor) accounts,min(ts) start,max(ts) end from events"
                        ).fetchone()
                    )
                )
                if app.state.scored:
                    manifest = app.state.summary
                    manifest["dataset"] = manifest["release"]
                    manifest["policy_version"] = manifest["version"]
                    manifest["coverage"] = sorted(manifest.get("rejected", {}))
                    manifest["metrics"] = None
                    results = path.with_name("v2-results.json")
                    if results.exists():
                        report = json.loads(results.read_text())
                        test = report["test"]["self_z"]
                        manifest["metrics"] = {
                            "method": "self_z",
                            "period": "held_out",
                            "day_roc_auc": test["ROC"],
                            "account_precision_at_10": test["P10"],
                            "scenario_recall_at_20": [
                                test["S1"],
                                test["S2"],
                                test["S3"],
                            ],
                        }
        else:
            app.state.cases = {}
            app.state.summary = {}
        with Store(path.parent).transaction() as (_, ca):
            app.state.audit = Ledger(path.with_name("audit.sqlite"), ca)
        if POLICY.api_sec.enabled:
            app.state.vault.seed()
        yield

    def connect():
        c = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
        c.row_factory = sqlite3.Row
        if context_path.exists():
            c.execute("attach ? as aux", (context_path.as_uri() + "?mode=ro",))
        return c

    app = FastAPI(lifespan=lifespan)
    hosts = ["127.0.0.1", "localhost", "[::1]", "testserver"]
    hosts.extend(
        h.strip()
        for h in os.getenv("THREATSEAL_ALLOWED_HOSTS", "").split(",")
        if h.strip()
    )
    local = re.compile(
        r"https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::([0-9]{1,5}))?", re.IGNORECASE
    )

    @app.middleware("http")
    async def browser_boundary(request: Request, call_next):
        for origin in request.headers.getlist("origin"):
            match = local.fullmatch(origin)
            if not match or int(match[1] or 0) > 65535:
                return Response(status_code=403)
        if any(
            v.lower() == "cross-site" for v in request.headers.getlist("sec-fetch-site")
        ):
            return Response(status_code=403)
        actor = request.headers.get("x-admin-actor")
        try:
            admin = identity(app.state, actor) if actor else None
        except HTTPException:
            return Response(
                '{"detail":"Unknown admin account"}', 422, media_type="application/json"
            )
        token = client.set(
            (
                admin,
                request.client.host if request.client else None,
                request.headers.get("user-agent", "")[:256],
            )
        )
        try:
            return await call_next(request)
        finally:
            client.reset(token)

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts, www_redirect=False)

    quarantine = list
    if POLICY.phishing.enabled:
        email_router, get_actor_email_alerts = make_router(
            path, connect, POLICY, lambda: app.state.profiles
        )
        app.include_router(email_router)
    if POLICY.api_sec.enabled:
        api_sec_router, get_actor_api_alerts, authorize_api_request, quarantine = (
            make_api_sec_router(path, connect, POLICY, app.state)
        )
        app.include_router(api_sec_router)
        app.include_router(audit_router(path, app.state))
        app.include_router(make_comms_router(path, app.state, POLICY))
        register_vault(
            app,
            path,
            POLICY,
            get_actor_email_alerts if POLICY.phishing.enabled else lambda actor: [],
        )

        @app.post("/v1/authorize", tags=["API Security"])
        def authorize(
            payload: AuthorizeRequest,
            x_sentinel_key: str | None = Header(None),
        ):
            require_sentinel_key(x_sentinel_key)
            return authorize_api_request(payload)

    register_directory(app, quarantine)

    @app.get("/v1/summary")
    def summary():
        return app.state.summary

    def known_actor(c, actor):
        actor = actor.upper()
        if not c.execute(
            "select 1 from scores where actor=? limit 1", (actor,)
        ).fetchone():
            raise HTTPException(404, "Account outside the scored cohort")
        return actor

    @app.get("/v1/cases")
    def cases(
        q: str = "",
        stage: investigation.Stage | None = None,
        limit: int = Query(50, ge=1, le=300),
    ):
        match = q.strip().casefold()
        return [
            case
            for case in app.state.ranking.values()
            if (
                match in case["actor"].casefold()
                or match in (case["display_name"] or "").casefold()
            )
            and (stage is None or stage in case["stages"])
        ][:limit]

    @app.get("/v1/cases/{actor}")
    def campaign(actor: str):
        if not app.state.scored:
            raise HTTPException(503, "Precompute v2 features and scores")
        with closing(connect()) as c:
            actor = known_actor(c, actor)
            case = app.state.ranking.get(actor)
            if case is None:
                raise HTTPException(404, "No ranked campaign for this account")
            window = case["window"]
            rows = investigation.score_range(c, actor, window["from"], window["to"])
            timeline = [
                {
                    "day": r["day"],
                    "score": r["score"],
                    "self_score": r["self_z"],
                    "stages": json.loads(r["stages"]),
                    "reasons": investigation.day_reasons(r, app.state.directory),
                    "departure_window": bool(r["hr"]),
                }
                for r in rows
            ]
            ldap = c.execute("select * from users where actor=?", (actor,)).fetchone()
            return {
                **case,
                "timeline": timeline,
                "narrative": investigation.narrative(timeline),
                "ldap": dict(ldap) if ldap else None,
                **(
                    {"email_alerts": get_actor_email_alerts(actor)}
                    if POLICY.phishing.enabled
                    else {}
                ),
                **(
                    {"api_alerts": get_actor_api_alerts(actor)}
                    if POLICY.api_sec.enabled
                    else {}
                ),
            }

    @app.get("/v1/actors/{actor}/series")
    def actor_series(
        actor: str, start: investigation.FromDate, end: investigation.ToDate
    ):
        investigation.validate_period(start, end)
        if not app.state.scored:
            raise HTTPException(503, "Precompute v2 features and scores")
        with closing(connect()) as c:
            actor = known_actor(c, actor)
            return {"actor": actor, "days": investigation.series(c, actor, start, end)}

    @app.get("/v1/graph/{actor}")
    def actor_graph(
        actor: str, start: investigation.FromDate, end: investigation.ToDate
    ):
        investigation.validate_period(start, end)
        if not app.state.scored:
            raise HTTPException(503, "Precompute v2 features and scores")
        with closing(connect()) as c:
            actor = known_actor(c, actor)
            reasons = [
                reason
                for row in investigation.score_range(c, actor, start, end)
                for reason in investigation.day_reasons(row)
            ]
            return {
                "actor": actor,
                **person(app.state.directory, actor),
                **investigation.graph(c, reasons, app.state.directory),
            }

    @app.get("/v1/suspects")
    def suspects(q: str = ""):
        if app.state.scored:
            return [
                {
                    "actor": case["actor"],
                    "display_name": case["display_name"],
                    "day": case["peak_day"],
                    "score": case["score"],
                    "signals": len(case["stages"]),
                    "reason": case["top_reason"] or "Unusual activity",
                }
                for case in app.state.ranking.values()
                if q.casefold() in case["actor"].casefold()
            ]
        result = []
        for actor, days in sorted(app.state.cases.items()):
            if not days or q.lower() not in actor.lower():
                continue
            best = max(days.values(), key=lambda d: (d["score"], d["day"]))
            result.append(
                {
                    "actor": actor,
                    "day": best["day"],
                    "score": best["score"],
                    "signals": len(best["reasons"]),
                    "reason": max(best["reasons"], key=lambda reason: reason["points"])[
                        "title"
                    ],
                }
            )
        return sorted(result, key=lambda d: (d["score"], d["day"]), reverse=True)

    @app.get("/v1/investigate/{actor}/events")
    def investigate_events(
        actor: str, start: investigation.FromDate, end: investigation.ToDate
    ):
        investigation.validate_period(start, end)
        actor = actor.upper()
        with closing(connect()) as c:
            if not c.execute(
                "select 1 from events where actor=? limit 1", (actor,)
            ).fetchone():
                raise HTTPException(404, "Account outside the snapshot")
            rows = c.execute(
                "select * from events where actor=? and ts>=? and ts<=? order by ts,source,id",
                (actor, str(start), f"{end}T23:59:59.999999"),
            )
            return {
                "actor": actor,
                "from": start,
                "to": end,
                "events": list(
                    describe_events(
                        c,
                        (dict(row) for row in rows),
                        app.state.directory,
                        app.state.has_owners,
                    )
                ),
            }

    @app.get("/v1/investigate/{actor}")
    def investigate(actor: str, day: date):
        actor = actor.upper()
        with closing(connect()) as c:
            if app.state.scored:
                actor = known_actor(c, actor)
                score = c.execute(
                    "select * from scores where actor=? and day=?", (actor, str(day))
                ).fetchone()
                case = {
                    "day": str(day),
                    "score": round(score["self_z"], 2) if score is not None else 0,
                    "stage_score": round(score["score"], 2) if score is not None else 0,
                    "ranking_method": "peak_self_baseline",
                    "reasons": investigation.day_reasons(score, app.state.directory)
                    if score is not None
                    else [],
                }
                days = [
                    r[0]
                    for r in c.execute(
                        """select day from scores where actor=?
                       and (self_z>0 or score>0) order by day desc""",
                        (actor,),
                    )
                ]
            else:
                stored = app.state.cases.get(actor, {})
                case = stored.get(
                    day.isoformat(), {"day": str(day), "score": 0, "reasons": []}
                )
                days = sorted(stored, reverse=True)
            rows = c.execute(
                "select * from events where actor=? and ts>=? and ts<? order by ts,source,id",
                (
                    actor,
                    f"{day - timedelta(days=1)}T22:50:00"
                    if day > date.min
                    else str(day),
                    f"{day}T23:59:59.999999",
                ),
            )
            events = {(r["source"], r["id"]): dict(r) for r in rows}
            if app.state.scored:
                events.update(investigation.evidence_events(c, case["reasons"]))
            if not case["reasons"] and not any(
                e["ts"].startswith(str(day)) for e in events.values()
            ):
                raise HTTPException(404, "No activity for this account and day")
            return dict(
                actor=actor,
                peak_score=app.state.ranking.get(actor, {}).get("score"),
                **person(app.state.directory, actor),
                days=days,
                **case,
                events=sorted(
                    describe_events(
                        c, events.values(), app.state.directory, app.state.has_owners
                    ),
                    key=lambda row: (row["ts"], row["source"], row["id"]),
                ),
            )

    @app.get("/v1/investigate/{actor}/export")
    def export(actor: str, day: date):
        case = investigate(actor, day)
        case.pop("days")
        case["release"] = app.state.summary["release"]
        case["policy_version"] = app.state.summary["version"]
        try:
            body, checksum = append_export(path.with_name("exports.log"), case)
        except ChainError as exc:
            raise HTTPException(
                409, "Export log failed integrity verification"
            ) from exc
        except OSError as exc:
            raise HTTPException(503, "Export log is unavailable") from exc
        app.state.audit.record_event(
            "case.exported",
            "case",
            actor,
            "Case evidence downloaded",
            case="CASE-" + actor,
            details={"export_sha256": checksum},
        )
        prev_checksum = json.loads(body).get("prev_export_sha256")
        return Response(
            body,
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="case-{day}.json"',
                "X-Checksum-SHA256": checksum,
                "X-Prev-Checksum-SHA256": prev_checksum or "genesis",
                "Cache-Control": "no-store",
            },
        )

    @app.get("/v1/exports/verify")
    def verify_exports(
        expected_head: str | None = Query(None, pattern=r"^[a-fA-F0-9]{64}$"),
    ):
        try:
            chain = read_chain(path.with_name("exports.log"))
        except (ChainError, OSError) as exc:
            return {
                "ok": False,
                "count": 0,
                "head": None,
                "expected_head_match": None,
                "error": "Export log is unavailable"
                if isinstance(exc, OSError)
                else str(exc),
                "recent": [],
            }
        head = chain[-1]["export_sha256"] if chain else None
        match = None if expected_head is None else head == expected_head.lower()
        return {
            "ok": match is not False,
            "count": len(chain),
            "head": head,
            "expected_head_match": match,
            "error": None
            if match is not False
            else "Export log head differs from the saved checksum",
            "recent": chain[-10:][::-1],
        }

    @app.post("/v1/exports/verify-file")
    async def verify_file(request: Request):
        from starlette.concurrency import run_in_threadpool

        limit = 10 * 1024 * 1024
        payload = bytearray()
        async for chunk in request.stream():
            # JSON escapes can expand the exact input file by up to six times.
            if len(payload) + len(chunk) > 6 * limit + 1024:
                raise HTTPException(413, "Export exceeds 10 MiB")
            payload.extend(chunk)
        try:
            body = await run_in_threadpool(json.loads, payload)
            exact = body["case_json"].encode("utf-8")
            expected = body.get("expected_head")
            if expected is not None and (
                not isinstance(expected, str)
                or len(expected) != 64
                or any(ch not in "0123456789abcdefABCDEF" for ch in expected)
            ):
                raise ValueError
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError) as exc:
            raise HTTPException(
                422,
                "Supply case_json as exact UTF-8 text and an optional SHA-256 expected_head",
            ) from exc
        if len(exact) > limit:
            raise HTTPException(413, "Export exceeds 10 MiB")

        def check():
            result = {
                "ok": False,
                "sha256": digest(exact),
                "prev_export_sha256": None,
                "in_chain": False,
                "head": None,
                "error": None,
            }
            try:
                chain = read_chain(path.with_name("exports.log"))
                result["head"] = chain[-1]["export_sha256"] if chain else None
                try:
                    _, predecessor = verify_bytes(exact, chain)
                except RecursionError as exc:
                    raise HTTPException(422, "Export nesting too deep") from exc
                result.update(in_chain=True, prev_export_sha256=predecessor)
                if expected and result["head"] != expected.lower():
                    raise ChainError("Export log head differs from the saved checksum")
                result["ok"] = True
            except (OSError, ValueError) as exc:
                result["error"] = (
                    "Export log is unavailable"
                    if isinstance(exc, OSError)
                    else str(exc)
                )
            return result

        return await run_in_threadpool(check)

    # A fresh URL namespace also bypasses already cached pre-CP4 imports.
    dashboard = DashboardFiles(directory=ROOT / "frontend", html=True, check_dir=False)
    app.mount("/desk-assets", dashboard, name="desk-assets")
    app.mount("/", dashboard, name="dashboard")
    return app


app = create_app()
