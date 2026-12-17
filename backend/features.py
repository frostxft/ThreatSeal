"""Daily observations plus separately dated session summaries."""

import json
import sqlite3
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta

from .baseline import calculate
from .importer import DB
from .policy import POLICY

NAMES = [
    "after_logon",
    "usb",
    "after_usb",
    "files",
    "external",
    "http",
    "foreign",
    "supervisor",
    "job",
    "competitor_mail",
    "hacking",
    "exe",
    "archive",
    "new_type",
    "personal",
    "competitor_attach",
    "leak",
    "cloud",
    "recipients",
    "switch",
    "logons",
    "after_file",
    "competitor_web",
    "first_usb",
]


def boundaries(first, last):
    start = date.fromisoformat(first[:10])
    span = (date.fromisoformat(last[:10]) - start).days + 1
    return [
        (start + timedelta(days=int(p * span))).isoformat() for p in (0, 0.6, 0.8, 1)
    ]


def ownership(c, cutoff):
    counts = defaultdict(Counter)
    owners = {}
    for (
        pc,
        ts,
        user,
    ) in c.execute("""select pc,ts,actor from events where source='logon' and action='Logon'
 union all select pc,ts,actor from aux.context where action='Logon' order by 2,1,3"""):
        day = ts[:10]
        if day >= cutoff:
            break
        history = counts[pc]
        history[user] += 1
        owners.setdefault(pc, {})[day] = history.most_common(1)[0][0]
    return owners


def switches(c, actor, pc, ts, owner):
    # Require a subsequent owner logon before attributing mail to that session.
    end = (datetime.fromisoformat(ts) + timedelta(hours=1)).isoformat()
    rows = c.execute(
        """select source,id,actor,ts,action,email_to_count from events
 where actor=? and ts>? and ts<=? and pc=? and source in ('email','logon')
 union all select source,id,actor,ts,action,email_to_count from aux.context
 where actor=? and ts>? and ts<=? and pc=? order by 4""",
        (owner, ts, end, pc) * 2,
    )
    login = None
    for src, key, user, time, action, n in rows:
        if action == "Logon":
            login = [src, key]
        if action == "Logoff":
            login = None
        if login and action == "Send" and n >= 5:
            return (
                time,
                login,
                [src, key],
                f"Email attributed to {user} ({n} recipients) followed {actor} on {pc}. Possible credential misuse, sender identity unconfirmed.",
            )
    return None


def daily(c, actor, owners):
    from bisect import bisect_left

    directory = list(
        c.execute(
            "select month,role,supervisor from ldap where actor=? order by month",
            (actor,),
        )
    )
    months = [r[0] for r in directory]

    def profile(day):
        i = bisect_left(months, day[:7] + "~") - 1
        return directory[i][1:] if i >= 0 else ("Unknown", None)

    days = {}

    def add(day, key=None, ref=None, n=1):
        if day not in days:
            days[day] = (Counter(), defaultdict(list), [])
        counts, refs, notes = days[day]
        if key:
            counts[key] += n
            if len(refs[key]) < 100:
                refs[key].append(ref)
        return counts, refs, notes

    active = {}
    seen = set()
    usb = False
    sessions = []
    owner_days = {}
    for row in c.execute(
        """select ts,source,id,pc,action,tags,file_ext,file_header_type,email_to_count,competitor_flag,self_send_flag,external
 from events where actor=? order by ts,source,id""",
        (actor,),
    ):
        (
            ts,
            src,
            key,
            pc,
            action,
            tags,
            ext,
            header,
            n,
            competitor,
            personal,
            external,
        ) = row
        day = ts[:10]
        ref = [src, key]
        after = not POLICY.start_hour <= int(ts[11:13]) < POLICY.end_hour
        counts, refs, notes = add(day)
        if action == "Logon":
            active[pc] = [actor, day, pc, ts, ts, 0, 0, 0]
            sessions.append(active[pc])
            add(day, "logons", ref)
            if after:
                add(day, "after_logon", ref)
            if pc not in owner_days:
                owner_days[pc] = sorted(owners.get(pc, {}))
            past = owner_days[pc]
            i = bisect_left(past, day)
            if i:
                owner = owners[pc][past[i - 1]]
                if owner != actor:
                    add(day, "foreign", ref)
                    if owner == profile(day)[1]:
                        add(day, "supervisor", ref)
                    match = switches(c, actor, pc, ts, owner)
                    if match:
                        time, login, mail, note = match
                        _, links, details = add(time[:10], "switch", ref)
                        links["switch"].extend([login, mail])
                        details.append(note)
        session = active.get(pc)
        if (
            session
            and ts[:10] != session[1]
            and datetime.fromisoformat(ts) - datetime.fromisoformat(session[3])
            > timedelta(hours=24)
        ):
            active.pop(pc)
            session = None
        if session:
            session[4] = ts
            session[5] += 1
            session[6] += src == "file"
            session[7] += action == "Connect"
        if action == "Logoff":
            active.pop(pc, None)
        if src == "http":
            add(day, "http", ref)
            if competitor:
                add(day, "competitor_web", ref)
            if tags:
                for tag in tags.split(","):
                    add(day, tag, ref)
        elif action == "Connect":
            add(day, "usb", ref)
            if not usb:
                add(day, "first_usb", ref)
            usb = True
            if after:
                add(day, "after_usb", ref)
        elif src == "file":
            add(day, "files", ref)
            if after:
                add(day, "after_file", ref)
            if header == "exe" or ext == "exe":
                add(day, "exe", ref)
            if ext in ("zip", "7z", "rar") or header == "zip":
                add(day, "archive", ref)
            if ext and ext not in seen:
                add(day, "new_type", ref)
            seen.add(ext)
        elif src == "email":
            if n > counts["recipients"]:
                counts["recipients"] = n
                refs["recipients"] = [ref]
            if competitor:
                add(day, "competitor_mail", ref)
            if external:
                add(day, "external", ref, external)
                if personal:
                    add(day, "personal", ref)
                if competitor:
                    add(day, "competitor_attach", ref)
    c.executemany("insert into sessions values(?,?,?,?,?,?,?,?)", sessions)
    for day, (counts, refs, notes) in days.items():
        yield (
            actor,
            day,
            profile(day)[0],
            json.dumps([counts[k] for k in NAMES]),
            json.dumps(refs),
            json.dumps(notes),
        )


def prepare(c):
    import os

    c.execute("attach ? as aux", (os.fspath(DB.with_name("context.sqlite")),))
    cohort = json.loads(c.execute("select data from manifest").fetchone()[0])["users"]
    if set(cohort) != {x[0] for x in c.execute("select actor from aux.ranked")}:
        raise ValueError("Context cohort mismatch")
    c.executescript("""drop table if exists daily;drop table if exists sessions;drop table if exists owners;
 create table daily(actor,day,role,vals,refs,notes,stats,primary key(actor,day));
 create table sessions(actor,day,pc,start,end,events,copies,connections);
 create table owners(pc,day,actor,primary key(pc,day));""")
    cutoff = boundaries(*c.execute("select min(ts),max(ts) from events").fetchone())[1]
    owners = ownership(c, cutoff)
    c.executemany(
        "insert into owners values(?,?,?)",
        ((p, d, a) for p, v in owners.items() for d, a in v.items()),
    )
    for i, actor in enumerate(cohort):
        c.executemany(
            "insert into daily values(?,?,?,?,?,?,null)", daily(c, actor, owners)
        )
        if i % 50 == 0:
            print("Processed", i, flush=True)
    print("Computing baselines", flush=True)
    records = (
        {"actor": a, "day": d, "role": role, "values": json.loads(v)}
        for a, d, role, v in c.execute(
            "select actor,day,role,vals from daily order by day,actor"
        )
    )
    c.executemany(
        "update daily set stats=? where actor=? and day=?",
        (
            (
                json.dumps({k: r[k] for k in ("history", "own", "peer", "novel")}),
                r["actor"],
                r["day"],
            )
            for r in calculate(records)
        ),
    )
    c.commit()


if __name__ == "__main__":
    with sqlite3.connect(DB) as db:
        prepare(db)
