import sqlite3
from collections import defaultdict
from datetime import datetime, timedelta


def detect(rows):
    active = {}
    last = {}
    cases = defaultdict(dict)
    for e in rows:
        when = datetime.fromisoformat(e["ts"])
        pc = e["pc"]
        ref = [e["source"], e["id"]]
        if e["source"] == "device":
            if e["detail"] == "Connect":
                active[pc] = (when, ref)
            else:
                active.pop(pc, None)
        kind = None
        if e["external"]:
            kind = "External attachment"
            refs = [ref]
            points = 45
        elif e["source"] == "file" and pc in active:
            start, connect = active[pc]
            if timedelta(0) < when - start <= timedelta(minutes=10):
                kind = "Removable media copy after USB connection"
                refs = [connect, ref]
                points = 40
        if not kind:
            continue
        case = cases[e["ts"][:10]]

        def add(title, value, links, case=case):
            item = case.setdefault(title, {"title": title, "points": value, "refs": []})
            item["refs"].extend(links)

        add(kind, points, refs)
        for other, (prev, links) in last.items():
            if other != kind and when - prev <= timedelta(hours=1):
                add("Both channels within one hour", 15, links + refs)
        last[kind] = (when, refs)
    return {
        day: {
            "day": day,
            "score": sum(f["points"] for f in findings.values()),
            "reasons": list(findings.values()),
        }
        for day, findings in cases.items()
    }


def index(c):
    c.row_factory = sqlite3.Row
    actors = [r[0] for r in c.execute("select distinct actor from events")]
    return {
        a: detect(
            c.execute(
                "select * from events where actor=? and (source in ('device','file') or external>0) order by ts,source,id",
                (a,),
            )
        )
        for a in actors
    }
