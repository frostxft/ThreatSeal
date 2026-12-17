"""Exact-event evaluation. No answer-derived values enter the scoring pipeline."""

import csv
import io
import json
import sqlite3
import sys
import tarfile
from datetime import date, datetime
from itertools import groupby
from pathlib import Path
from statistics import median

import numpy as np
from sklearn.metrics import (
    auc,
    average_precision_score,
    precision_recall_curve,
    roc_auc_score,
)
from sklearn.neural_network import MLPRegressor

from .detector import index
from .features import boundaries
from .importer import DB, labels
from .rules import WATCH
from .scoring import rolling


def truth(path):
    result = []
    with tarfile.open(path) as archive:
        for record in labels(path):
            scenario = record["scenario"]
            member = f"answers/r4.2-{scenario}/" + record["details"]
            for row in csv.reader(io.TextIOWrapper(archive.extractfile(member))):
                if not row:
                    continue
                day = datetime.strptime(row[2], "%m/%d/%Y %H:%M:%S").date().isoformat()
                result.append((record["user"], scenario, row[3], day, (row[0], row[1])))
    return result


def target(events, lo, hi):
    days = set()
    people = {}
    refs = set()
    starts = {}
    for owner, scenario, actor, day, ref in events:
        starts[owner] = min(day, starts.get(owner, day))
        if lo <= day < hi:
            days.add((actor, day))
            people[owner] = scenario
            refs.add(ref)
    return days, people, refs, starts


def ratio(n, d):
    return round(n / d, 5) if d else None


def select(validation):
    # Tie-break by average precision, then prefer the simpler campaign score.
    return max(
        validation, key=lambda k: (validation[k]["P10"] or 0, validation[k]["AP"] or 0)
    )


def autoencoder_scores(c, cutoff):
    """Fit on the same causal z inputs as Isolation Forest, training days only."""
    keys, vectors = [], []
    for actor, day, vals, stats in c.execute(
        "select actor,day,vals,stats from daily order by actor,day"
    ):
        bands = json.loads(stats)
        source = bands["own"] or bands["peer"]
        vectors.append(source[2] if source else [0.0] * len(json.loads(vals)))
        keys.append((actor, day))
    matrix = np.asarray(vectors)
    train = matrix[np.array([day < cutoff for _, day in keys])]
    model = MLPRegressor(hidden_layer_sizes=(12, 4, 12), max_iter=300, random_state=42)
    model.fit(train, train)
    errors = np.mean((matrix - model.predict(matrix)) ** 2, axis=1)
    return dict(zip(keys, errors, strict=True))


def load(c, autoencoder=False):
    legacy = index(c)
    data = []
    neural = (
        autoencoder_scores(
            c,
            boundaries(*c.execute("select min(day),max(day) from daily").fetchone())[1],
        )
        if autoencoder
        else {}
    )
    for r in c.execute("select * from scores order by actor,day"):
        row = dict(r)
        old = legacy[row["actor"]].get(row["day"], {})
        row["old"] = old.get("score", 0)
        row["old_refs"] = [
            ref for reason in old.get("reasons", []) for ref in reason["refs"]
        ]
        row["ordinal"] = date.fromisoformat(row["day"]).toordinal()
        row["stages"] = json.loads(row["stages"])
        row["plain_stages"] = json.loads(row["plain_stages"])
        row["reasons"] = json.loads(row["reasons"])
        row["hr_day"] = row["score"] * (1.5 if row["hr"] else 1)
        row["hybrid"] = row["score"] * (0.8 + 0.4 * row["model"])
        if neural:
            row["autoencoder"] = neural[row["actor"], row["day"]]
        data.append(row)
    return data


def rank(rows, kind):
    key = {
        "no_watch": "plain",
        "campaign": "score",
        "hr": "hr_day",
        "stages": "plain",
    }.get(kind, kind)
    by_day = np.array([r[key] for r in rows])
    cases = []
    for actor, group in groupby(rows, key=lambda r: r["actor"]):
        batch = list(group)
        if kind in ("no_watch", "campaign", "hr", "hybrid"):
            windows = rolling(
                (
                    r["ordinal"],
                    r["hybrid"]
                    if kind == "hybrid"
                    else r["plain"]
                    if kind == "no_watch"
                    else r["score"],
                    r["plain_stages"] if kind == "no_watch" else r["stages"],
                    kind == "hr" and r["hr"],
                )
                for r in batch
            )
            peak = max(
                (score, -i, start) for i, (score, start, _) in enumerate(windows)
            )
            score, negative, start = peak
            picked = [r for r in batch[: -negative + 1] if r["ordinal"] >= start]
        else:
            best = max(batch, key=lambda r: (r[key], r["day"]))
            score = best[key]
            picked = [best]
        if score > 0:
            cases.append((score, actor, picked))
    cases.sort(key=lambda x: (-x[0], x[1]))
    if kind == "old":
        cases.sort(key=lambda x: (x[0], x[2][0]["day"]), reverse=True)
    return by_day, cases


def evidence(row, kind):
    if kind == "old":
        return set(map(tuple, row["old_refs"]))
    if kind in ("model", "autoencoder", "self_z", "peer_z"):
        return set()
    return {
        tuple(ref)
        for r in row["reasons"]
        if kind not in ("no_watch", "stages") or r["key"] not in WATCH
        for ref in r["refs"]
    }


def measure(rows, kind, targets, threshold):
    days, people, refs, starts = targets
    scores, cases = rank(rows, kind)
    y = np.array([(r["actor"], r["day"]) in days for r in rows])
    result = {
        "ROC": round(float(roc_auc_score(y, scores)), 5) if len(set(y)) == 2 else None,
        "AP": round(float(average_precision_score(y, scores)), 5) if y.any() else None,
    }
    if y.any():
        precision, recall, _ = precision_recall_curve(y, scores)
        result["PR"] = round(float(auc(recall, precision)), 5)
    else:
        result["PR"] = None
    order = sorted(
        range(len(rows)),
        key=lambda i: (-scores[i], -rows[i]["ordinal"], rows[i]["actor"]),
    )
    for k in (20, 50, 100):
        result["D" + str(k)] = ratio(int(y[order[:k]].sum()), min(k, len(rows)))
    for k in (5, 10, 20):
        top = {a for _, a, _ in cases[:k]}
        hits = len(top & people.keys())
        result["P" + str(k)] = ratio(hits, k)
        result["R" + str(k)] = ratio(hits, len(people))
    top = {actor for _, actor, _ in cases[:20]}
    for s in "123":
        subset = {a for a, v in people.items() if v == s}
        result["S" + s] = ratio(len(subset & top), len(subset))
    linked = set()
    for _, _, picked in cases[:20]:
        for row in picked:
            linked.update(evidence(row, kind))
    result["event"] = (
        ratio(len(linked & refs), len(refs))
        if kind not in ("model", "autoencoder", "peer_z", "self_z")
        else None
    )
    detections = {}
    for row, v, hit in zip(rows, scores, y):
        actor = row["actor"]
        if (
            hit
            and actor in people
            and v >= threshold
            and v > 0
            and actor not in detections
        ):
            detections[actor] = (
                row["ordinal"] - date.fromisoformat(starts[actor]).toordinal()
            )
    result["delay"] = median(detections.values()) if detections else None
    result["detected"] = len(detections)
    result["top"] = [a for _, a, _ in cases[:20]]
    result["false_positives"] = []
    for score, actor, picked in cases:
        if actor in people:
            continue
        reasons = sorted(
            (
                (r["contribution"], day["day"], r["title"], r["explanation"])
                for day in picked
                for r in day["reasons"]
            ),
            reverse=True,
        )
        result["false_positives"].append(
            [actor, round(score, 2), picked[0]["day"], picked[-1]["day"], reasons[:3]]
        )
        if len(result["false_positives"]) == 5:
            break
    return result


def evaluate(data, events):
    split = boundaries(min(r["day"] for r in data), max(r["day"] for r in data))
    train = [r for r in data if r["day"] < split[1]]
    kinds = [
        "old",
        "self_z",
        "peer_z",
        "stages",
        "no_watch",
        "campaign",
        "hr",
        "model",
        "hybrid",
    ]
    if "autoencoder" in data[0]:
        kinds.append("autoencoder")
    thresholds = {
        kind: float(np.quantile(rank(train, kind)[0], 0.99)) for kind in kinds
    }
    report = {"split": split, "thresholds": thresholds}
    for name, lo, hi in [
        ("validation", split[1], split[2]),
        ("test", split[2], split[3]),
        ("full", split[0], split[3]),
    ]:
        rows = [r for r in data if lo <= r["day"] < hi]
        targets = target(events, lo, hi)
        report[name] = {
            "days": len(rows),
            "positive_days": sum((r["actor"], r["day"]) in targets[0] for r in rows),
            "people": len(targets[1]),
            "events": len(targets[2]),
            "scenarios": [list(targets[1].values()).count(s) for s in "123"],
        }
        for kind in kinds:
            if name == "full" and kind in ("hr", "model", "hybrid", "autoencoder"):
                continue
            report[name][kind] = measure(rows, kind, targets, thresholds[kind])
        if name == "validation":
            report["selected"] = select(
                {k: report[name][k] for k in ("campaign", "hybrid")}
            )
    return report


if __name__ == "__main__":
    with sqlite3.connect(DB) as c:
        data = load(c, autoencoder=True)
    report = evaluate(data, truth(Path(sys.argv[1])))
    DB.with_name("v2-results.json").write_text(json.dumps(report, indent=2))
