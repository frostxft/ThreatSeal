"""Strictly causal device fingerprint anomaly detection."""

from .models import ApiEvent, event_field, parse_ts
from .policy import ApiSecPolicy


def check_fingerprint(
    event: ApiEvent, history: list[dict], policy: ApiSecPolicy, add
) -> None:
    """Detect new, switched, and shared device fingerprints against earlier history."""
    fp = (event.device_fingerprint or "").strip()
    if not fp:
        return

    event_ts = parse_ts(event.ts)
    actor_seen: set[str] = set()
    latest_actor_event: tuple[float, int, str, str] | None = None
    shared_actors: set[str] = set()

    for idx, item in enumerate(history):
        if event_field(item, "id") == event.id:
            continue
        item_fp = (event_field(item, "device_fingerprint") or "").strip()
        if not item_fp:
            continue
        raw_ts = event_field(item, "ts")
        if not raw_ts:
            continue
        delta = (event_ts - parse_ts(raw_ts)).total_seconds()
        if delta < 0:
            continue

        item_actor = (event_field(item, "actor") or "").strip().upper()
        if item_actor == event.actor.upper():
            actor_seen.add(item_fp)
            if delta <= policy.session_change_seconds:
                candidate = (-delta, idx, item_fp, str(raw_ts))
                if latest_actor_event is None or candidate[:2] > latest_actor_event[:2]:
                    latest_actor_event = candidate
        elif item_actor and item_fp == fp and delta <= policy.shared_device_seconds:
            shared_actors.add(str(item_actor))

    if actor_seen and fp not in actor_seen:
        add(
            "fingerprint_new_device",
            "fingerprint",
            (
                f"Actor {event.actor} used a previously unseen device fingerprint "
                f"({fp}); {len(actor_seen)} prior device(s) on record."
            ),
            {
                "actor": event.actor,
                "device_fingerprint": fp,
                "prior_fingerprints": sorted(actor_seen),
            },
        )

    if latest_actor_event is not None:
        neg_delta, _, prev_fp, prev_ts = latest_actor_event
        if prev_fp != fp:
            elapsed = round(-neg_delta, 1)
            add(
                "fingerprint_changed",
                "fingerprint",
                (
                    f"Actor {event.actor} switched device fingerprint from {prev_fp} "
                    f"to {fp} within {elapsed}s (window {policy.session_change_seconds}s)."
                ),
                {
                    "actor": event.actor,
                    "previous_fingerprint": prev_fp,
                    "previous_ts": prev_ts,
                    "current_fingerprint": fp,
                    "elapsed_seconds": elapsed,
                    "window_seconds": policy.session_change_seconds,
                },
            )

    if shared_actors:
        others = sorted(shared_actors)
        add(
            "fingerprint_shared_device",
            "fingerprint",
            (
                f"Device fingerprint {fp} used by {event.actor} was also used by "
                f"{', '.join(others)} within {policy.shared_device_seconds}s."
            ),
            {
                "actor": event.actor,
                "device_fingerprint": fp,
                "other_actors": others,
                "window_seconds": policy.shared_device_seconds,
            },
        )
