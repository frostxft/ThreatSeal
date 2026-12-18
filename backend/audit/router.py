from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import Field

from ..api_sec.router import FALLBACK_DIRECTORY
from ..comms.crypto import Strict, canonical, encode
from ..comms.router import authorize
from ..directory import privileged
from ..exports import ChainError, digest, read_chain
from .store import ANON, client, events, snapshot

DEMO = {
    **FALLBACK_DIRECTORY,
    "AMM0014": {"display_name": "Alec Mannix Mcneil", "role": "Director"},
    "ARD0509": {"display_name": "Abdul Ralph Deleon", "role": "Technician"},
}


def profile(state, actor):
    return state.profiles.get(actor) or state.directory.get(actor) or DEMO.get(actor)


def identity(state, actor, *, elevated=False, active=False):
    actor = actor.strip().upper()
    user = profile(state, actor)
    if not user:
        raise HTTPException(422, "Unknown directory account")
    if elevated and not privileged(user.get("role")):
        raise HTTPException(403, "Privileged account required")
    if active and (user.get("leaver") or state.api_store().is_quarantined(actor)):
        raise HTTPException(403, "Active account required")
    return actor, user.get("display_name") or actor, user.get("role") or "employee"


def analyst(state):
    admin = client.get()[0]
    if not admin:
        raise HTTPException(422, "Select an analyst first")
    return identity(state, admin[0], active=True, elevated=True)


class Session(Strict):
    event_type: Literal[
        "dashboard.sign_in", "dashboard.sign_out", "dashboard.view", "case.viewed"
    ]
    target_id: str = Field(default="dashboard", max_length=64)


class Transfer(Strict):
    to_actor: str
    reason: str = Field(min_length=1, max_length=500)


class Status(Strict):
    status: Literal["open", "in_review", "escalated", "closed"]
    note: str = Field(default="", max_length=1000)


def make_router(path, state):
    router = APIRouter(prefix="/v1/audit", tags=["Audit"])
    protected = [Depends(authorize)]

    @router.get("/events")
    def audit_events(
        event_type: str = "",
        actor: str = "",
        target: str = "",
        case_id: str = "",
        outcome: str = "",
        limit: int = 100,
    ):
        with state.audit.transaction() as db:
            return events(
                db,
                min(max(limit, 1), 500),
                event_type=event_type,
                actor_id=actor,
                target_id=target,
                case_id=case_id,
                outcome=outcome,
            )

    @router.get("/verify")
    def verify():
        with state.audit.transaction() as db:
            return state.audit.verify(db)

    @router.post("/session", dependencies=protected)
    def session(item: Session):
        case = item.event_type == "case.viewed"
        if case:
            identity(state, item.target_id)
        if (
            item.event_type in ("dashboard.sign_in", "dashboard.sign_out")
            and not client.get()[0]
        ):
            raise HTTPException(422, "Select an analyst first")
        head = state.audit.record_event(
            item.event_type,
            "case" if case else "dashboard",
            item.target_id,
            item.event_type.replace(".", " ").replace("_", " "),
            case="CASE-" + item.target_id if case else None,
        )
        if not head:
            raise HTTPException(503, "Audit unavailable")
        return {"recorded": True}

    @router.get("/custody")
    def investigations():
        with state.audit.transaction() as db:
            return [
                dict(r)
                for r in db.execute(
                    "SELECT * FROM case_custody WHERE custodian_id IS NOT NULL ORDER BY updated_at_utc DESC"
                )
            ]

    @router.get("/custody/{actor}")
    def detail(actor: str):
        with state.audit.transaction() as db:
            return snapshot(db, actor)

    def mutate(actor, action, **fields):
        who = analyst(state)
        actor = identity(state, actor)[0]
        with state.audit.transaction(True) as db:
            before = snapshot(db, actor)
            if (
                action == "status_change"
                and fields["status"] == before["custody"]["status"]
            ):
                action = "note"
            return state.audit.change(db, actor, action, who, **fields)

    @router.post("/custody/{actor}/claim", dependencies=protected)
    def claim(actor: str):
        return mutate(actor, "claim", assignee=analyst(state), status="open")

    @router.post("/custody/{actor}/transfer", dependencies=protected)
    def transfer(actor: str, item: Transfer):
        if not item.reason.strip():
            raise HTTPException(422, "Reason required")
        return mutate(
            actor,
            "transfer",
            assignee=identity(state, item.to_actor, elevated=True, active=True),
            note=item.reason,
        )

    @router.post("/custody/{actor}/status", dependencies=protected)
    def status(actor: str, item: Status):
        return mutate(actor, "status_change", status=item.status, note=item.note)

    @router.get("/custody/{actor}/export", dependencies=protected)
    def packet(actor: str):
        actor, name, role = identity(state, actor)
        who = client.get()[0] or ANON
        ledger = state.audit
        try:
            chain = read_chain(path.with_name("exports.log"))
        except (ChainError, OSError) as exc:
            raise HTTPException(409, "Cannot verify export log") from exc
        docs = state.linked_docs(actor)
        with ledger.transaction(True) as db:
            if not ledger.verify(db)["ok"]:
                raise HTTPException(409, "Broken audit chain")
            snapshot(db, actor)
            row = ledger.change(db, actor, "export", who)
            view = snapshot(db, actor)
            package = {
                "standard": "ISO/IEC 27037 & NIST SP 800-86 (local prototype)",
                "case_id": row["case_id"],
                "suspect": {"actor": actor, "display_name": name, "role": role},
                "custody": row,
                "custody_chain": view["custody_history"],
                "related_audit_events": view["related_audit_events"],
                "linked_vault_docs": docs,
                "export_log_head": chain[-1]["export_sha256"] if chain else None,
                "audit_chain_head": view["related_audit_events"][0]["entry_sha256"],
                "exported_by": who[0],
                "exported_at_utc": row["updated_at_utc"],
                "root_pubkey_fingerprint": ledger.fingerprint,
            }
            sha = digest(canonical(package))
            package.update(
                packet_sha256=sha,
                ml_dsa_65_signature=encode(ledger.ca.sign_digest(sha)),
            )
            body = canonical(package)
            ledger.append(
                db,
                "case.packet_exported",
                "case",
                actor,
                "Custody packet sealed",
                case=row["case_id"],
                details={"packet_sha256": sha},
            )
        return Response(
            body,
            media_type="application/json",
            headers={
                "Cache-Control": "no-store",
                "X-Checksum-SHA256": digest(body),
                "X-Signature-Alg": "ML-DSA-65",
                "Content-Disposition": f'attachment; filename="CASE-{actor}.json"',
            },
        )

    return router
