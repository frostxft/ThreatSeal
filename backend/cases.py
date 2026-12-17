"""Read the precomputed ranking and evidence for the investigation API."""

import json
from collections import defaultdict
from datetime import date, timedelta
from typing import Annotated, Literal

from fastapi import HTTPException, Query

from .features import NAMES
from .presentation import describe_events, person, plain_reason

Stage = Literal["S0", "S1", "S2", "S3", "S4"]
FromDate = Annotated[date, Query(alias="from")]
ToDate = Annotated[date, Query(alias="to")]


def table_exists(conn, name):
    return (
        conn.execute(
            "select 1 from sqlite_master where type='table' and name=?", (name,)
        ).fetchone()
        is not None
    )


def ranked_cases(conn):
    cases = {}
    peaks = conn.execute("""
        select actor, day, self_z, role, department, leaver
        from (
            select actor, day, self_z,
                   row_number() over (partition by actor order by self_z desc, day desc) as place
            from scores
        )
        left join users using(actor)
        where place=1 and self_z>0
        order by self_z desc, actor
    """)
    for actor, day, score, role, dept, leaver in peaks:
        window = conn.execute(
            """
            select window_start, day, coverage, retrospective
            from scores
            where actor=? and day between ? and ? and window_start<=?
            order by retrospective desc, day limit 1
        """,
            (actor, day, str(date.fromisoformat(day) + timedelta(days=59)), day),
        ).fetchone()
        start, end, stages, campaign_score = window
        strongest = max(
            (
                reason
                for row in conn.execute(
                    "select reasons from scores where actor=? and day between ? and ?",
                    (actor, start, end),
                )
                for reason in json.loads(row[0])
            ),
            key=lambda reason: reason["contribution"],
            default=None,
        )
        peak = conn.execute(
            "select model,hr from scores where actor=? and day=?", (actor, day)
        ).fetchone()
        cases[actor] = {
            "actor": actor,
            "role": role,
            "dept": dept,
            "score": round(score, 4),
            "ranking_method": "peak_self_baseline",
            "peak_day": day,
            "window": {"from": start, "to": end},
            "stages": json.loads(stages),
            "campaign_score": round(campaign_score, 4),
            "top_reason": strongest["title"] if strongest else None,
            "departure": bool(leaver),
            "departure_window": bool(peak[1]),
            "model_agreement": round(peak[0], 4),
        }
    return cases


def day_reasons(row, directory=None):
    return [
        {**plain_reason(reason, directory or {}), "points": reason["contribution"]}
        for reason in json.loads(row["reasons"])
    ]


def narrative(timeline):
    findings = sorted(
        (
            (reason["contribution"], day["day"], reason["title"])
            for day in timeline
            for reason in day["reasons"]
        ),
        key=lambda item: (-item[0], item[1], item[2]),
    )
    chosen = {}
    for _, day, title in findings:
        chosen.setdefault(title, day)
        if len(chosen) == 2:
            break
    if not chosen:
        return "The account ranked on its change from past activity. No stage reason matched in this window."
    observations = " and ".join(f"“{title}” on {day}" for title, day in chosen.items())
    prefix = (
        "The strongest signal was" if len(chosen) == 1 else "The strongest signals were"
    )
    return f"{prefix} {observations}. Review the linked records to determine what happened."


def score_range(conn, actor, start, end):
    return conn.execute(
        "select * from scores where actor=? and day between ? and ? order by day",
        (actor, str(start), str(end)),
    )


def evidence_events(conn, reasons):
    result = {}
    has_context = any(row[1] == "aux" for row in conn.execute("pragma database_list"))
    for source, key in sorted(
        {tuple(ref) for reason in reasons for ref in reason["refs"]}
    ):
        row = conn.execute(
            "select * from events where source=? and id=?", (source, key)
        ).fetchone()
        if row is None and has_context:
            row = conn.execute(
                "select * from aux.context where source=? and id=?", (source, key)
            ).fetchone()
        if row is not None:
            event = dict(row)
            event.setdefault("detail", event.get("action"))
            result[source, key] = event
    return result


def validate_period(start, end):
    if end < start or (end - start).days >= 60:
        raise HTTPException(422, "Use an inclusive date range of 1 to 60 days")


def band(stats, index):
    if stats is None:
        return None
    center, spread, z = (column[index] for column in stats)
    return {
        "median": center,
        "scale": spread,
        "lower": round(max(0, center - spread), 3),
        "upper": round(center + spread, 3),
        "z": z,
    }


def series(conn, actor, start, end):
    rows = conn.execute(
        "select day,vals,stats from daily where actor=? and day between ? and ? order by day",
        (actor, str(start), str(end)),
    )
    result = []
    for day, vals, stats in rows:
        stats = json.loads(stats)
        result.append(
            {
                "day": day,
                "history_days": stats["history"],
                "features": {
                    name: {
                        "value": value,
                        "own": band(stats["own"], i),
                        "peer": band(stats["peer"], i),
                        "novel": i in stats["novel"],
                    }
                    for i, (name, value) in enumerate(
                        zip(NAMES, json.loads(vals), strict=True)
                    )
                },
            }
        )
    return result


def graph(conn, reasons, directory):
    nodes = {}
    edges = defaultdict(list)

    def node(kind, value, **extra):
        key = f"{kind}:{value}"
        nodes[key] = {"id": key, "type": kind, "label": value, **extra}
        return key

    def edge(src, dst, label, event):
        edges[src, dst, label].append(
            {
                "ts": event["ts"],
                "ref": [event["source"], event["id"]],
                "summary": event["summary"],
                "detail": event.get("detail"),
                "usual_account": event["usual_account"],
                "usual_account_name": event["usual_account_name"],
            }
        )

    events = describe_events(
        conn, evidence_events(conn, reasons).values(), directory, True
    )
    for event in sorted(events, key=lambda e: e["ts"]):
        actor = node("actor", event["actor"], **person(directory, event["actor"]))
        pc = node("pc", event["pc"])
        if event["usual_account"]:
            nodes[pc].update(
                usual_account=event["usual_account"],
                usual_account_name=event["usual_account_name"],
            )
        edge(actor, pc, "recorded_on", event)
        if event["source"] in {"file", "device"}:
            obj = node(event["source"], event.get("detail") or event["action"])
            edge(pc, obj, event["action"].lower(), event)
        if event["source"] in {"http", "email"}:
            destinations = event.get("recipient_domains") or (
                event["detail"] if event["source"] == "http" else ""
            )
            origin = pc
            if event["source"] == "email":
                origin = node(
                    "email", event["id"], recipient_count=event.get("email_to_count")
                )
                edge(pc, origin, "email_record", event)
            for domain in filter(None, destinations.split(",")):
                edge(origin, node("domain", domain), event["action"].lower(), event)
    return {
        "nodes": list(nodes.values()),
        "edges": [
            {"from": src, "to": dst, "relation": label, "observations": refs}
            for (src, dst, label), refs in edges.items()
        ],
    }
