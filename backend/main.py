import hashlib
import json
import sqlite3
from contextlib import asynccontextmanager, closing
from datetime import date, timedelta

from fastapi import FastAPI, HTTPException, Response
from fastapi.staticfiles import StaticFiles

from .detector import index
from .importer import DB, ROOT


def create_app(path=DB):
    @asynccontextmanager
    async def lifespan(app):
        if path.exists():
            with closing(connect()) as c:
                app.state.cases = index(c)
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
        else:
            app.state.cases = {}
            app.state.summary = {}
        yield

    def connect():
        c = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
        c.row_factory = sqlite3.Row
        return c

    app = FastAPI(lifespan=lifespan)

    @app.get("/v1/summary")
    def summary():
        return app.state.summary

    @app.get("/v1/suspects")
    def suspects(q: str = ""):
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

    @app.get("/v1/investigate/{actor}")
    def investigate(actor: str, day: date):
        days = app.state.cases.get(actor, {})
        case = days.get(day.isoformat())
        if not case:
            raise HTTPException(404, "No finding for this account and day")
        with closing(connect()) as c:
            rows = c.execute(
                "select * from events where actor=? and ts>=? and ts<? order by ts,source,id",
                (
                    actor,
                    str(day - timedelta(days=1)) + "T22:50:00",
                    str(day + timedelta(days=1)),
                ),
            )
            return dict(
                actor=actor,
                days=sorted(days, reverse=True),
                **case,
                events=[dict(r) for r in rows],
            )

    @app.get("/v1/investigate/{actor}/export")
    def export(actor: str, day: date):
        case = investigate(actor, day)
        case.pop("days")
        case["release"] = app.state.summary["release"]
        case["policy_version"] = app.state.summary["version"]
        body = json.dumps(case, sort_keys=True, indent=2).encode()
        return Response(
            body,
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="case-{day}.json"',
                "X-Checksum-SHA256": hashlib.sha256(body).hexdigest(),
            },
        )

    app.mount("/", StaticFiles(directory=ROOT / "frontend", html=True, check_dir=False))
    return app


app = create_app()
