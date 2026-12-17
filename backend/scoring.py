"""Precompute day contributions and rolling campaigns without answer data."""

import json
import sqlite3
from collections import Counter, deque
from datetime import date, timedelta

import numpy as np
from sklearn.ensemble import IsolationForest

from .features import NAMES, boundaries
from .importer import DB
from .policy import POLICY
from .rules import CORE, WATCH, reasons


def coverage(stages):
    return (
        1
        + 0.15 * max(0, len(stages) - 1)
        + (0.4 if "S3" in stages and ("S0" in stages or "S1" in stages) else 0)
    )


def rolling(rows):
    """Each input is (ordinal, score, stages, departure). Return a trailing score per day."""
    queue = deque()
    stages = Counter()
    total = 0
    for day, value, signals, hr in rows:
        queue.append((day, value, signals))
        total += value
        stages.update(signals)
        while queue[0][0] <= day - POLICY.campaign_days:
            _, v, expired = queue.popleft()
            total -= v
            stages.subtract(expired)
        active = sorted(k for k, v in stages.items() if v)
        yield (
            round(max(0, total) * coverage(active) * (1.5 if hr else 1), 5),
            queue[0][0],
            active,
        )


def score_day(vals, stats, refs, notes):
    rs = reasons(vals, stats, refs, notes)
    self_score = peer_score = 0
    z = []
    for i, k in enumerate(NAMES):
        personal = stats["own"]
        peer = stats["peer"]
        p = peer[2][i] if peer else 0
        u = personal[2][i] if personal else p
        z.append(u)
        if k in CORE:
            novelty = 3 if i in stats["novel"] else 0
            self_score += max(0, u - 1) + novelty if personal else 0
            peer_score += (
                max(0, u - 1) + novelty + (0.35 * max(0, p - 2) if personal else 0)
            )
    selected = rs[:6]
    plain = [r for r in rs if r["key"] not in WATCH][:6]

    def pack(items):
        return sum(r["contribution"] for r in items), sorted(
            {r["stage"] for r in items}
        )

    return self_score, peer_score, *pack(plain), *pack(selected), selected, z


def departure(last):
    dt = date.fromisoformat(last + "-01")
    return (dt.replace(day=28) + timedelta(days=4)).replace(day=1)


def fit(matrix, training):
    model = IsolationForest(random_state=42, n_estimators=100, n_jobs=2).fit(
        matrix[training]
    )
    raw = -model.score_samples(matrix)
    return np.searchsorted(np.sort(raw[training]), raw) / training.sum()


def link_visits(c, actor, day, rs):
    for reason in rs:
        if reason["key"] not in ("leak", "cloud"):
            continue
        linked = set()
        for src, key in reason["refs"]:
            pc, ts = c.execute(
                "select pc,ts from events where source=? and id=?", (src, key)
            ).fetchone()
            rows = c.execute(
                """select source,id,action,ts from events where actor=? and pc=? and ts>=? and ts<? and source in ('logon','device') order by ts""",
                (
                    actor,
                    pc,
                    day,
                    (date.fromisoformat(day) + timedelta(days=1)).isoformat(),
                ),
            )
            login = connection = None
            for source, ident, action, time in rows:
                if time < ts:
                    if action == "Logon":
                        login = (source, ident)
                    if action == "Logoff":
                        login = connection = None
                    if action == "Connect":
                        connection = (source, ident)
                    if action == "Disconnect":
                        connection = None
                elif action == "Disconnect" and connection:
                    linked.add((source, ident))
                    break
                elif action in ("Connect", "Logoff"):
                    break
            if connection:
                linked.add(connection)
                if login:
                    linked.add(login)
        if linked:
            reason["refs"].extend(sorted(linked))
            reason["explanation"] += (
                " A USB connection was recorded on the same workstation before the visit."
            )


def prepare(c):
    users = {
        a: departure(m)
        for a, m in c.execute("select actor,last_seen_month from users where leaver")
    }
    lo, hi = c.execute("select min(day),max(day) from daily").fetchone()
    cutoff = boundaries(lo, hi)[1]
    c.executescript("""drop table if exists scores;
 create table scores(actor,day,self_z,peer_z,plain,plain_stages,score,stages,reasons,hr,model,campaign,window_start,coverage,retrospective,primary key(actor,day));""")
    rows = []
    matrix = []
    for actor, day, v, refs, notes, stats in c.execute(
        "select actor,day,vals,refs,notes,stats from daily order by actor,day"
    ):
        self_z, peer_z, plain, ps, score, stages, rs, z = score_day(
            *map(json.loads, (v, stats, refs, notes))
        )
        link_visits(c, actor, day, rs)
        hr = actor in users and 0 < (users[actor] - date.fromisoformat(day)).days <= 60
        rows.append(
            (
                actor,
                day,
                self_z,
                peer_z,
                plain,
                json.dumps(ps),
                score,
                json.dumps(stages),
                json.dumps(rs),
                hr,
            )
        )
        matrix.append(z)
    model = fit(np.asarray(matrix), np.array([r[1] < cutoff for r in rows]))
    from itertools import groupby

    def output():
        for _, items in groupby(zip(rows, model), key=lambda x: x[0][0]):
            group = list(items)
            windows = rolling(
                (date.fromisoformat(r[1]).toordinal(), r[6], json.loads(r[7]), False)
                for r, _ in group
            )
            for (row, m), (value, start, stages) in zip(group, windows):
                yield (
                    *row,
                    float(m),
                    value,
                    date.fromordinal(start).isoformat(),
                    json.dumps(stages),
                    value * (1.5 if row[-1] else 1),
                )

    c.executemany("insert into scores values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", output())
    c.commit()


if __name__ == "__main__":
    with sqlite3.connect(DB) as conn:
        prepare(conn)
