from cryptography.exceptions import InvalidSignature, InvalidTag
from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi.responses import JSONResponse
from pydantic import Field

from ..api_sec.analyzer import analyze_event
from ..api_sec.models import ApiEvent, utc_now_iso
from ..audit.router import identity, profile
from ..audit.store import client
from ..comms.crypto import Strict, canonical
from ..comms.router import Send, authorize
from ..directory import privileged
from .store import Upload, Vault

THRESHOLD = 15
INTEGRITY = (InvalidSignature, InvalidTag, ValueError, KeyError, TypeError)


class Open(Strict):
    actor: str = Field(min_length=1, max_length=64)
    mfa_verified: bool = False
    second_approver: str | None = None
    strict_ad_lifecycle: bool = False
    pc: str | None = Field(default=None, max_length=64)
    simulate_tamper: bool = False


class ACL(Strict):
    grant_actor: str | None = None
    revoke_actor: str | None = None
    allowed_roles: list[str] | None = Field(default=None, max_length=100)


class Share(Strict):
    to_branch: str
    sender_actor: str
    note: str = Field(default="", max_length=500)


def permitted(doc, actor, user):
    return (
        actor == doc["owner_actor"]
        or actor in doc["allowed_actors"]
        or user.get("role") in doc["allowed_roles"]
        or (doc["classification"] == "internal" and not user.get("leaver"))
    )


def assess(state, item, doc, email):
    actor = item.actor
    user = profile(state, actor) or {}
    rank = state.ranking.get(actor, {})
    score = rank.get("score", rank.get("peak_score")) or 0
    blocked = bool(state.api_store().is_quarantined(actor))
    elevated = score >= THRESHOLD and doc["classification"] != "internal"
    risk = {
        "peak_score": score,
        "quarantined": blocked,
        "leaver": bool(user.get("leaver")),
        "cp2_email_alert_count": len(email(actor)),
        "adaptive_step_up": elevated,
        "pc": item.pc,
    }
    reasons = []
    if not user:
        reasons.append("Unknown directory account")
    elif not permitted(doc, actor, user):
        reasons.append("ACL denied access to another employee's document")
    if blocked:
        reasons.append("Sender quarantined")
    if item.strict_ad_lifecycle and risk["leaver"]:
        reasons.append("Departed employee")
    if (
        elevated
        or doc["classification"] == "restricted"
        or doc["require_dual_approval"]
    ):
        valid = False
        if item.second_approver:
            try:
                second = identity(
                    state, item.second_approver, elevated=True, active=True
                )
                valid = second[0] != actor
            except HTTPException:
                pass
        if not item.mfa_verified or not valid:
            if elevated:
                reasons.append(
                    f"Adaptive step-up · CP1 score {score} requires MFA and dual approval"
                )
            if not item.mfa_verified:
                reasons.append("MFA required")
            if not valid:
                reasons.append("Choose another active privileged approver")
    return risk, reasons


def register_vault(app, path, policy, email):
    state = app.state
    vault = state.vault = Vault(path.parent, state)
    state.linked_docs = vault.linked
    router = APIRouter(prefix="/v1/vault/docs", tags=["Vault"])
    protected = [Depends(authorize)]

    def log(action, key, actor, summary, outcome="allow", **data):
        user = profile(state, actor) or {}
        who = client.get()[0] or (actor, user.get("display_name"), user.get("role"))
        state.audit.record_event(
            "vault." + action,
            "document",
            key,
            summary,
            case="CASE-" + actor,
            who=who,
            outcome=outcome,
            details={"actor": actor, **data},
        )

    def deny(
        key, actor, reasons, risk=None, action="deny", owner=None, operation="open"
    ):
        reason = " · ".join(reasons)
        event = ApiEvent(
            ts=utc_now_iso(),
            actor=actor,
            method="POST",
            endpoint="/v1/vault/docs/" + key + "/" + operation,
            status=403,
            object_id=key,
            object_owner=owner,
            pc=(risk or {}).get("pc"),
            scenario="corporate_vault",
            synthetic=True,
        )
        alert = analyze_event(event, [], policy.api_sec, {}, state.profiles)
        code = (
            "bola_owner_mismatch" if reasons[0].startswith("ACL") else "vault_" + action
        )
        alert.update(
            score=100,
            raw_score=100,
            verdict="high",
            top_reason=reason,
            categories=["access_control"],
            reasons=[
                {
                    "code": code,
                    "category": "access_control",
                    "severity": "high",
                    "points": 100,
                    "plain_title": reason,
                    "plain_summary": reason,
                    "explanation": reason,
                    "evidence": {"doc_id": key},
                }
            ],
        )
        state.api_store().record(event, alert)
        log(action, key, actor, reason, "deny", alert_id=alert["id"])
        return JSONResponse(
            {
                "allowed": False,
                "reasons": reasons,
                "risk_context": risk or {},
                "alert_id": alert["id"],
            },
            403,
        )

    @router.get("")
    def documents():
        with vault.transaction() as db:
            try:
                return vault.list_docs(db)
            except INTEGRITY as exc:
                raise HTTPException(
                    409, "Document metadata failed verification"
                ) from exc

    @router.post("", dependencies=protected)
    def upload(item: Upload):
        item.owner_actor = identity(state, item.owner_actor)[0]
        item.allowed_actors = [identity(state, a)[0] for a in item.allowed_actors]
        creator = (client.get()[0] or (item.owner_actor,))[0]
        if state.api_store().is_quarantined(creator):
            raise HTTPException(403, "Account quarantined")
        with vault.transaction() as db:
            doc = vault.create(db, item, creator)
        log(
            "upload",
            doc["doc_id"],
            creator,
            "Encrypted document and registered digest",
            sha256=doc["content_sha256"],
        )
        return doc

    @router.post("/{key}/open", dependencies=protected)
    def open_doc(key: str, item: Open, response: Response):
        response.headers["Cache-Control"] = "no-store"
        actor = item.actor = item.actor.strip().upper()
        if not actor:
            raise HTTPException(422, "Employee ID required")
        risk = {}
        with vault.transaction() as db:
            try:
                doc, wire = vault.get(db, key)
                risk, reasons = assess(state, item, doc, email)
                if reasons:
                    return deny(key, actor, reasons, risk, owner=doc["owner_actor"])
                body = vault.read(doc, wire, item.simulate_tamper)
            except INTEGRITY:
                return deny(
                    key,
                    actor,
                    ["Document integrity verification failed"],
                    risk,
                    "tamper",
                )
            except HTTPException as exc:
                if exc.status_code != 403:
                    raise
                return deny(key, actor, [exc.detail], risk)
        log(
            "open",
            key,
            actor,
            "Document opened",
            risk=risk,
            approver=item.second_approver,
            mfa=item.mfa_verified,
        )
        return {
            "allowed": True,
            "reasons": ["Directory, access policy and integrity checks passed"],
            "risk_context": risk,
            "content_text": body,
        }

    @router.post("/{key}/verify", dependencies=protected)
    def verify(key: str):
        actor = (client.get()[0] or ("anonymous_viewer",))[0]
        with vault.transaction() as db:
            try:
                vault.read(*vault.get(db, key))
            except INTEGRITY:
                return deny(
                    key,
                    actor,
                    ["Document integrity verification failed"],
                    action="tamper",
                    operation="verify",
                )
        log("verify", key, actor, "Verified signature and authentication tag")
        return {"ok": True}

    @router.post("/{key}/acl", dependencies=protected)
    def acl(key: str, item: ACL):
        admin = client.get()[0]
        if not admin:
            raise HTTPException(422, "Select an analyst first")
        actor = admin[0]
        with vault.transaction() as db:
            try:
                doc, wire = vault.get(db, key)
            except INTEGRITY:
                return deny(
                    key,
                    actor,
                    ["Metadata verification failed"],
                    action="tamper",
                    operation="acl",
                )
            if (
                actor != doc["owner_actor"] and not privileged(admin[2])
            ) or state.api_store().is_quarantined(actor):
                return deny(
                    key,
                    actor,
                    ["Only the owner or a privileged analyst may change access"],
                    operation="acl",
                )
            actors = set(doc["allowed_actors"])
            if item.grant_actor:
                actors.add(identity(state, item.grant_actor)[0])
            if item.revoke_actor:
                actors.discard(identity(state, item.revoke_actor)[0])
            doc["allowed_actors"] = sorted(actors)
            if item.allowed_roles is not None:
                doc["allowed_roles"] = item.allowed_roles
            vault.save(db, doc, wire)
        log(
            "acl", key, actor, "Updated document permissions", changes=item.model_dump()
        )
        return doc

    @router.post("/{key}/share", dependencies=protected)
    def share(key: str, item: Share):
        actor = identity(state, item.sender_actor)[0]
        with vault.transaction() as db:
            try:
                doc, _ = vault.get(db, key)
            except INTEGRITY:
                return deny(
                    key,
                    actor,
                    ["Metadata verification failed"],
                    action="tamper",
                    operation="share",
                )
            if not permitted(
                doc, actor, profile(state, actor)
            ) or state.api_store().is_quarantined(actor):
                return deny(key, actor, ["Reference sharing denied"], operation="share")
            ref = {
                k: doc[k]
                for k in ("doc_id", "title", "classification", "content_sha256")
            }
            ref["note"] = item.note
            message = state.send_reference(
                Send(
                    from_branch=doc["home_branch"],
                    to_branch=item.to_branch,
                    sender_actor=actor,
                    subject="Vault reference",
                    body=canonical(ref).decode(),
                )
            )
        log(
            "share",
            key,
            actor,
            "Sent encrypted reference",
            msg_id=message["msg_id"],
            to_branch=item.to_branch,
        )
        return message

    @app.get("/v1/overview/posture")
    def posture():
        count = len(documents())
        with vault.comms.transaction() as (db, _):
            messages = db.execute("SELECT count(*) FROM messages").fetchone()[0]
            active = db.execute(
                "SELECT count(*) FROM branches WHERE revoked=0"
            ).fetchone()[0]
        with state.audit.transaction() as db:
            audit = state.audit.verify(db)
        return {
            "cp1": {"cases": len(state.ranking)},
            "cp2": {"email_alerts": len(email(None))},
            "cp3": {"messages": messages, "active_branches": active},
            "cp4": {"documents": count},
            "audit": audit,
        }

    app.include_router(router)
