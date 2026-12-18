"""Retrospective review of the local CERT snapshot, independent of ranking."""

import json
from collections import defaultdict, deque
from datetime import date, datetime
from urllib.parse import urlencode

from backend.cases import table_exists
from backend.features import NAMES


def month_gap(day, last):
    return (int(day[:4]) - int(last[:4])) * 12 + int(day[5:7]) - int(last[5:7])


def scan(conn, profiles, shared):
    rows = []

    def emit(kind, title, actor, ts, summary, severity="medium", pc=None, other=None):
        day = ts[:10]
        user = profiles.get(actor, {})
        linked = actor if user.get("in_scored_cohort") else other
        rows.append(
            {
                "id": f"{kind}-{actor}-{ts}-{pc}-{other}",
                "kind": kind,
                "category": "internal",
                "severity": severity,
                "actor": actor,
                "display_name": user.get("display_name"),
                "role": user.get("role"),
                "ts": ts,
                "day": day,
                "pc": pc,
                "related_actor": other,
                "related_name": profiles.get(other, {}).get("display_name"),
                "title": title,
                "summary": summary,
                "linked_case_url": "/?" + urlencode({"actor": linked, "day": day})
                if profiles.get(linked, {}).get("in_scored_cohort")
                else None,
            }
        )

    signals = {}
    staged = set()
    for actor, day, stages, reasons in conn.execute(
        "select actor,day,stages,reasons from scores where stages!='[]'"
    ):
        if json.loads(stages):
            staged.add((actor, day[:7]))
        signals[actor, day] = {r["key"] for r in json.loads(reasons)}
    for (
        actor,
        month,
        ts,
    ) in conn.execute("""select e.actor,substr(ts,1,7),min(ts) from events e join users u on u.actor=e.actor
        where u.leaver=1 and substr(ts,1,7)>last_seen_month group by e.actor,substr(ts,1,7)"""):
        gap = month_gap(month, profiles[actor]["last_seen_month"])
        if gap >= 2:
            emit(
                "ghost_account",
                "Activity after directory absence",
                actor,
                ts,
                f"Activity {gap} months after the last LDAP snapshot.",
                "high",
            )
        elif (actor, month) in staged:
            emit(
                "offboarding_window",
                "Final-month activity after last LDAP snapshot",
                actor,
                ts,
                "At least one scored stage in the final month. Exact departure date unknown.",
            )
    if table_exists(conn, "daily"):
        zips = {
            (a, d): n
            for a, d, n in conn.execute(
                "select actor,substr(ts,1,10),count(*) from events where source='file' and file_ext='zip' group by actor,substr(ts,1,10)"
            )
        }
        windows = defaultdict(deque)
        best = {}
        for actor, day, vals in conn.execute(
            "select actor,day,vals from daily order by actor,day"
        ):
            values = dict(zip(NAMES, json.loads(vals)))
            files, mail = values["files"], values["external"]
            if not (files or mail):
                continue
            window = windows[actor]
            ordinal = date.fromisoformat(day).toordinal()
            while window and ordinal - window[0][0] >= 14:
                window.popleft()
            window.append((ordinal, mail, files, zips.get((actor, day), 0)))
            _, attachments, copies, archives = map(sum, zip(*window))
            volume = attachments + copies
            if len(window) >= 4 and volume >= 10 and volume > best.get(actor, (0,))[0]:
                best[actor] = (volume, day, len(window), attachments, copies, archives)
        for actor, (_, day, n, a, c, z) in best.items():
            emit(
                "low_and_slow_drip",
                "Sustained outward activity",
                actor,
                day,
                f"{n} active days in 14 days · {a} external attachments · {c} removable copies including {z} ZIP files.",
            )
    has_aux = any(r[1] == "aux" for r in conn.execute("pragma database_list"))
    sql = """select pc,ts,actor,action from events where source='logon' and action='Logon'"""
    if has_aux:
        sql += (
            " union all select pc,ts,actor,action from aux.context where action='Logon'"
        )
    previous = {}
    usual = {u["usual_pc"]: u for u in profiles.values() if u["usual_pc"]}
    for pc, ts, actor, _ in conn.execute(sql + " order by 2,1,3"):
        if not pc or pc in shared:
            continue
        prior = previous.get(pc)
        previous[pc] = (actor, ts)
        if not prior or prior[0] == actor:
            continue
        first, start = prior
        delta = (
            datetime.fromisoformat(ts) - datetime.fromisoformat(start)
        ).total_seconds()
        if not 0 < delta <= 1800:
            continue
        role = (usual.get(pc, {}).get("role") or "").lower()
        flags = []
        if any(not 8 <= int(t[11:13]) < 18 for t in (start, ts)):
            flags.append("after hours")
        if "manager" in role or "director" in role:
            flags.append("management workstation")
        reasons = set()
        for account in (first, actor):
            for day in {start[:10], ts[:10]}:
                reasons.update(signals.get((account, day), set()))
        flags.extend(sorted(reasons & {"switch", "exe", "recipients"}))
        if conn.execute(
            "select 1 from events where actor=? and source='file' and (file_ext='exe' or file_header_type='exe') and ts between ? and ? limit 1",
            (first, start[:10], start),
        ).fetchone():
            flags.append("earlier executable copy")
        for table in ["events", "aux.context"] if has_aux else ["events"]:
            if conn.execute(
                f"select 1 from {table} where pc=? and actor=? and source='email' and ts>=? and ts<=strftime('%Y-%m-%dT%H:%M:%S',?,'+30 minutes') and email_to_count>=6 limit 1",
                (pc, actor, ts, ts),
            ).fetchone():
                flags.append("subsequent broad email")
                break
        level = (
            "high"
            if flags
            else "low"
            if any(profiles.get(a, {}).get("role") == "ITAdmin" for a in (first, actor))
            else "medium"
        )
        emit(
            "pc_handoff",
            "Workstation handoff",
            first,
            ts,
            f"{first} → {actor} on {pc} within {delta / 60:.1f} minutes. "
            + ", ".join(flags),
            level,
            pc,
            actor,
        )
    return sorted(
        rows,
        key=lambda r: ({"high": 2, "medium": 1, "low": 0}[r["severity"]], r["ts"]),
        reverse=True,
    )
