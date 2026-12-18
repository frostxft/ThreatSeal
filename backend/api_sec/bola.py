"""OWASP API1:2023 Broken Object Level Authorization (BOLA) detectors."""

import re

from .models import ApiEvent, canonical_target, event_field, parse_ts
from .policy import ApiSecPolicy

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
_HEX_ID_RE = re.compile(r"^[0-9a-f]{8,}$", re.IGNORECASE)
_PREFIX_INT_RE = re.compile(r"^[a-zA-Z]{1,16}[-_]\d+$")
_DENIED_STATUSES = frozenset({401, 403, 404})


def numeric_suffix(value: str):
    prefix = value.rstrip("0123456789")
    size = len(value) - len(prefix)
    if 0 < size <= 32:
        return prefix, int(value[-size:])
    return None


def is_id_segment(segment: str) -> bool:
    """Return True if a URL path segment looks like an object identifier."""
    if not segment:
        return False
    if segment.isdigit():
        return True
    if _PREFIX_INT_RE.match(segment):
        return True
    if _UUID_RE.match(segment):
        return True
    return bool(_HEX_ID_RE.match(segment))


def endpoint_prefix(endpoint: str, object_id: str | None = None) -> str:
    """Normalize an endpoint path to its collection prefix without trailing ID."""
    path = canonical_target(endpoint)[0].rstrip("/")
    if not path:
        return "/"
    parts = path.split("/")
    last = parts[-1]
    if len(parts) > 2 and (
        (object_id is not None and last == str(object_id)) or is_id_segment(last)
    ):
        return "/".join(parts[:-1]) or "/"
    return path


def _longest_consecutive_run(numbers: set[int]) -> list[int]:
    if not numbers:
        return []
    ordered = sorted(numbers)
    best_start = cur_start = 0
    best_len = cur_len = 1
    for idx in range(1, len(ordered)):
        if ordered[idx] == ordered[idx - 1] + 1:
            cur_len += 1
        else:
            cur_start = idx
            cur_len = 1
        if cur_len > best_len:
            best_start = cur_start
            best_len = cur_len
    return ordered[best_start : best_start + best_len]


def check_bola(event: ApiEvent, history: list[dict], policy: ApiSecPolicy, add) -> None:
    """Evaluate BOLA authorization, enumeration, sequential ID, and 403->200 rules."""
    caller = (event.token_owner or event.actor).strip().upper()
    if event.object_owner and caller != event.object_owner.strip().upper():
        add(
            "bola_owner_mismatch",
            "bola",
            (
                f"Token owner {caller} accessed object {event.object_id or event.endpoint} "
                f"owned by {event.object_owner}."
            ),
            {
                "actor": event.actor,
                "token_owner": caller,
                "object_owner": event.object_owner,
                "object_id": event.object_id,
                "endpoint": event.endpoint,
            },
        )

    if (
        event.tenant_id
        and event.object_tenant_id
        and event.tenant_id != event.object_tenant_id
    ):
        add(
            "bola_cross_tenant",
            "bola",
            (
                f"Actor {event.actor} in tenant {event.tenant_id} accessed an object "
                f"belonging to tenant {event.object_tenant_id}."
            ),
            {
                "actor": event.actor,
                "tenant_id": event.tenant_id,
                "object_tenant_id": event.object_tenant_id,
                "object_id": event.object_id,
                "endpoint": event.endpoint,
            },
        )

    event_ts = parse_ts(event.ts)
    window = policy.enum_window_seconds
    same_actor_window = []
    for item in history:
        if event_field(item, "id") == event.id:
            continue
        if (event_field(item, "actor") or "").strip().upper() != event.actor.upper():
            continue
        raw_ts = event_field(item, "ts")
        if not raw_ts:
            continue
        delta = (event_ts - parse_ts(raw_ts)).total_seconds()
        if 0 <= delta <= window:
            same_actor_window.append(item)

    if event.object_id:
        distinct_ids = {event.object_id}
        for item in same_actor_window:
            obj_id = event_field(item, "object_id")
            if obj_id:
                distinct_ids.add(str(obj_id))
        if len(distinct_ids) >= policy.enum_unique_threshold:
            add(
                "bola_enumeration",
                "bola",
                (
                    f"Actor {event.actor} accessed {len(distinct_ids)} distinct object IDs "
                    f"within {window}s (threshold {policy.enum_unique_threshold})."
                ),
                {
                    "actor": event.actor,
                    "unique_count": len(distinct_ids),
                    "threshold": policy.enum_unique_threshold,
                    "window_seconds": window,
                    "sample_ids": sorted(distinct_ids)[:12],
                },
            )

        match = numeric_suffix(str(event.object_id))
        if match:
            prefix, number = match
            by_num: dict[int, str] = {number: str(event.object_id)}
            for obj_id in distinct_ids:
                other = numeric_suffix(obj_id)
                if other and other[0] == prefix:
                    by_num[other[1]] = obj_id
            run = _longest_consecutive_run(set(by_num))
            if len(run) >= policy.sequential_min_run:
                run_labels = [by_num[num] for num in run]
                add(
                    "bola_sequential_ids",
                    "bola",
                    (
                        f"Actor {event.actor} queried {len(run)} sequential object IDs "
                        f"({run_labels[0]}..{run_labels[-1]}) within {window}s."
                    ),
                    {
                        "actor": event.actor,
                        "prefix": prefix,
                        "run_length": len(run),
                        "min_run": policy.sequential_min_run,
                        "sequence": run_labels,
                        "window_seconds": window,
                    },
                )

    if 200 <= event.status < 300:
        prefix = endpoint_prefix(event.endpoint, event.object_id)
        prior_denied = []
        for item in same_actor_window:
            status = event_field(item, "status")
            if status not in _DENIED_STATUSES:
                continue
            item_endpoint = event_field(item, "endpoint") or ""
            item_obj = event_field(item, "object_id")
            if endpoint_prefix(item_endpoint, item_obj) == prefix:
                prior_denied.append(
                    {
                        "id": event_field(item, "id"),
                        "ts": event_field(item, "ts"),
                        "endpoint": item_endpoint,
                        "status": status,
                    }
                )
        if len(prior_denied) >= policy.forbidden_burst_threshold:
            add(
                "bola_403_to_200",
                "bola",
                (
                    f"Actor {event.actor} received HTTP {event.status} on {prefix} after "
                    f"{len(prior_denied)} denied responses (401/403/404) within {window}s."
                ),
                {
                    "actor": event.actor,
                    "endpoint_prefix": prefix,
                    "endpoint": event.endpoint,
                    "denied_count": len(prior_denied),
                    "threshold": policy.forbidden_burst_threshold,
                    "window_seconds": window,
                    "prior_denied": prior_denied[-10:],
                },
            )
