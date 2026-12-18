"""Policy checks on host-supplied authorization context."""

from backend.directory import privileged

from .models import canonical_target, parse_ts


def evaluate(payload, event, user, profiles, policy, quarantined, add):
    hard = set()
    enforce = set()

    def deny(code, message, category="access_control", conditional=False):
        add(code, category, message, {"actor": event.actor, "endpoint": event.endpoint})
        (enforce if conditional else hard).add(code)

    path = canonical_target(event.endpoint)[0].casefold()
    role = (user.get("role") or "").casefold()
    size = event.response_bytes or 0
    settings = policy.api_sec
    if (
        payload.expected_payload_sha256
        and event.payload_sha256
        and payload.expected_payload_sha256.casefold()
        != event.payload_sha256.casefold()
    ):
        deny(
            "payload_hash_mismatch",
            "UI preview payload hash differs from executed payload hash.",
            "integrity",
        )
    if size >= settings.bulk_egress_bytes or "/transfer" in path or "/treasury" in path:
        other = (payload.second_approver or "").strip().upper()
        approver = profiles.get(other, {})
        if (
            other in (event.actor, event.token_owner)
            or not privileged(approver.get("role"))
            or approver.get("leaver")
            or other in quarantined
        ):
            deny(
                "dual_approval_missing",
                "A different active privileged approver is required.",
                conditional=True,
            )
    if user.get("leaver") and (
        settings.enforce_departed_block or payload.strict_ad_lifecycle
    ):
        deny(
            "ad_departed_account",
            "Strict lifecycle policy blocks a departed directory account.",
        )
    hr = (
        path.startswith("/api/v1/hr/")
        and event.object_owner
        and event.object_owner.upper() != event.actor
    )
    if ((path + "/").startswith("/api/v1/admin/") and not privileged(role)) or (
        hr
        and not any(k in role for k in ("hr", "humanresource", "manager", "director"))
    ):
        deny("ad_role_violation", "Directory role lacks permission for this resource.")
    if size > settings.standard_download_cap_bytes and not privileged(role):
        deny(
            "role_download_cap", "Response exceeds the standard employee download cap."
        )
    if (
        event.pc
        and user.get("usual_pc")
        and event.pc.upper() != user["usual_pc"].upper()
    ):
        support = (
            role == "itadmin"
            and policy.start_hour <= parse_ts(event.ts).hour < policy.end_hour
        )
        add(
            "ad_workstation_mismatch",
            "access_control",
            f"Requested from {event.pc}, usual workstation {user['usual_pc']}.",
            {"pc": event.pc, "usual_pc": user["usual_pc"]},
            override=20 if support else None,
        )
        if not support:
            hard.add("ad_workstation_mismatch")
    return hard, enforce
