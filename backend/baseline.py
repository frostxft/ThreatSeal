"""Causal daily reference distributions. No fitted state crosses backward in time."""

from collections import defaultdict, deque
from datetime import date

import numpy as np

from .policy import POLICY


def robust(samples):
    median = np.median(samples, axis=0)
    scale = np.maximum(
        POLICY.floor, 1.4826 * np.median(np.abs(samples - median), axis=0)
    )
    return median, scale


def calculate(records):
    """Input ordered by calendar day. Compare all accounts before updating history."""
    from itertools import groupby

    own = defaultdict(deque)
    peers = defaultdict(deque)
    for day, group in groupby(records, key=lambda r: r["day"]):
        ordinal = date.fromisoformat(day).toordinal()
        batch = list(group)

        def recent(queue, ordinal=ordinal):
            while queue and queue[0][0] < ordinal - POLICY.baseline_days:
                queue.popleft()
            return queue

        reference = {}
        for row in batch:
            actor, role = row["actor"], row["role"]
            x = np.array(row["values"], float)
            history = recent(own[actor])
            if role not in reference:
                peer = recent(peers[role])
                reference[role] = (
                    robust(np.array([p[1] for p in peer])) if peer else None
                )
            pop = reference[role]
            enough = len(history) >= POLICY.minimum_days
            values = np.array([p[1] for p in history])
            personal = robust(values) if enough else None

            def band(pair, x=x):
                if pair is None:
                    return None
                center, spread = pair
                z = np.clip((x - center) / spread, -POLICY.z_clip, POLICY.z_clip)
                return [a.round(3).tolist() for a in (center, spread, z)]

            row.update(
                history=len(history),
                own=band(personal),
                peer=band(pop),
                novel=np.flatnonzero((x > 0) & (values.max(axis=0) == 0)).tolist()
                if enough
                else [],
            )
            yield row
        for row in batch:
            entry = (ordinal, row["values"])
            own[row["actor"]].append(entry)
            peers[row["role"]].append(entry)
