"""Compare account rankings without using answer labels as input features."""

import json
import sqlite3
import sys
import warnings
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.exceptions import ConvergenceWarning
from sklearn.neural_network import MLPRegressor
from sklearn.preprocessing import StandardScaler

from .detector import index
from .importer import DB, labels


def features(c):
    cases = index(c)
    rows = c.execute("""select actor,substr(ts,1,10) as day,
 sum(external),count(distinct case when source='http' then detail end),
 sum(source='device' and detail='Connect'),sum(source='file'),count(distinct pc),
 sum(substr(ts,12,2)<'08' or substr(ts,12,2)>='18')
 from events group by actor,day order by day,actor""").fetchall()
    users = np.array([r[0] for r in rows])
    days = np.array([r[1] for r in rows])
    rules = np.array([cases[r[0]].get(r[1], {}).get("score", 0) for r in rows])
    return users, days, rules, np.array([r[2:] for r in rows], dtype=float)


def models(x, train):
    if train.sum() < 100:
        return {}, "Insufficient training rows"
    scaler = StandardScaler().fit(x[train])
    z = scaler.transform(x)

    def percentile(values):
        return (
            100
            * np.searchsorted(np.sort(values[train]), values, side="left")
            / train.sum()
        )

    forest = IsolationForest(random_state=42, n_jobs=1).fit(z[train])
    scores = {"forest": percentile(-forest.score_samples(z))}
    with warnings.catch_warnings():
        warnings.simplefilter("error", ConvergenceWarning)
        try:
            net = MLPRegressor(
                hidden_layer_sizes=(8, 2, 8), random_state=42, max_iter=400
            ).fit(z[train], z[train])
            scores["autoencoder"] = percentile(
                np.mean((net.predict(z) - z) ** 2, axis=1)
            )
        except ConvergenceWarning:
            return scores, "Autoencoder did not converge"
    return scores, "Converged"


def evaluate(users, days, rules, x, answers):
    start, end = map(datetime.fromisoformat, [min(days), max(days)])
    span = (end - start).days + 1
    boundaries = [
        (start + timedelta(days=int(span * p))).date().isoformat()
        for p in (0, 0.6, 0.8, 1)
    ]
    scores, status = models(x, days < boundaries[1])
    variants = {"rules": rules, **scores}
    for key, v in scores.items():
        variants["rules+" + key] = 0.8 * rules + 0.2 * v
    result = {
        "accounts": len(set(users)),
        "account_days": len(days),
        "training": {
            "from": boundaries[0],
            "until_exclusive": boundaries[1],
            "accounts": len(set(users[days < boundaries[1]])),
            "account_days": int((days < boundaries[1]).sum()),
        },
        "status": status,
        "seed": 42,
    }

    def iso(s):
        return datetime.strptime(s, "%m/%d/%Y %H:%M:%S").date().isoformat()

    for i, period in enumerate(("validation", "test"), 1):
        lo, hi = boundaries[i : i + 2]
        mask = (days >= lo) & (days < hi)
        eligible = set(users[mask])
        positive = {
            r["user"] for r in answers if iso(r["start"]) < hi and iso(r["end"]) >= lo
        } & eligible
        report = {
            "from": lo,
            "until_exclusive": hi,
            "accounts": len(eligible),
            "positives": len(positive),
        }
        for name, values in variants.items():
            peaks = {}
            for user, day, value in zip(users[mask], days[mask], values[mask]):
                if value > 0:
                    peaks[user] = max(
                        peaks.get(user, (-1, "")), (float(value), str(day))
                    )
            top = sorted(sorted(peaks), key=peaks.get, reverse=True)[:5]
            hits = len(positive.intersection(top))
            report[name] = {
                "top": top,
                "hits": hits,
                "precision": hits / len(top) if top else None,
                "recall": hits / len(positive) if positive else None,
            }
        result[period] = report
        if i == 1:
            result["selected"] = (
                max(variants, key=lambda k: report[k]["precision"] or 0)
                if positive
                else "rules"
            )
    return result


if __name__ == "__main__":
    with sqlite3.connect(DB) as c:
        report = evaluate(*features(c), labels(Path(sys.argv[1])))
    print(json.dumps(report, indent=2))
