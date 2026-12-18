"""Local recipient simulation. No message content goes into security logs."""

import sqlite3
import time

from cryptography.exceptions import InvalidSignature, InvalidTag
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import Field

from ..api_sec.analyzer import analyze_event
from ..api_sec.models import ApiEvent, utc_now_iso
from ..api_sec.router import FALLBACK_DIRECTORY, require_sentinel_key
from . import crypto, store


class Send(crypto.Route):
    subject: str = Field(min_length=1, max_length=256)
    body: str = Field(min_length=1, max_length=12000)
    simulate_tamper: bool = False
    simulate_rogue: bool = False
    strict_ad_lifecycle: bool = False


class Recipient(crypto.Strict):
    as_branch: str = Field(min_length=1, max_length=32)


def authorize(x_sentinel_key: str | None = Header(None)):
    require_sentinel_key(x_sentinel_key)


def make_router(path, state, policy):
    router = APIRouter(prefix="/v1/comms", tags=["Secure comms"])
    storage = store.Store(path.parent)
    protected = [Depends(authorize)]

    def deny(
        action,
        reason,
        actor="UNKNOWN",
        *,
        kind="denied",
        env=None,
        route=None,
        expected_fp=None,
        seal_meta=None,
    ):
        if (
            actor not in state.directory
            and actor not in FALLBACK_DIRECTORY
            and actor not in state.profiles
        ):
            actor = "UNKNOWN"
        event = ApiEvent(
            ts=utc_now_iso(),
            actor=actor,
            method="POST",
            endpoint="/v1/comms/" + action,
            status=403,
            scenario="secure_comms",
            synthetic=True,
        )
        alert = analyze_event(event, [], policy.api_sec, {}, state.profiles)
        alert.update(
            score=100,
            raw_score=100,
            verdict="high",
            top_reason=reason,
            categories=["secure_comms"],
            reasons=[
                {
                    "code": "comms_denied",
                    "category": "secure_comms",
                    "points": 100,
                    "severity": "high",
                    "plain_title": reason,
                    "plain_summary": reason,
                    "explanation": reason,
                    "evidence": {"status": 403},
                }
            ],
        )
        state.api_store().record(event, alert)
        meta = crypto.describe(env) if env is not None else {}
        from_branch = (
            env.from_branch
            if env is not None
            else (route.from_branch if route is not None else "—")
        )
        to_branch = (
            env.to_branch
            if env is not None
            else (route.to_branch if route is not None else "—")
        )
        seal_meta = seal_meta or {}
        actual_fp = seal_meta.get("actual_signer_fingerprint")
        signer_key_match = (
            (actual_fp == expected_fp)
            if (actual_fp is not None and expected_fp is not None)
            else None
        )
        store.record_rejected(
            storage.rejected_path,
            {
                "ts_utc": event.ts,
                "action": action,
                "kind": kind,
                "from_branch": from_branch,
                "to_branch": to_branch,
                "sender_actor": actor,
                "reason": reason,
                "msg_id": env.msg_id if env is not None else None,
                "nonce": env.nonce if env is not None else None,
                "kem_alg": env.kem_alg if env is not None else None,
                "sig_alg": env.sig_alg if env is not None else None,
                "expected_signer_fingerprint": expected_fp,
                "actual_signer_fingerprint": actual_fp,
                "signer_key_match": signer_key_match,
                "tamper_diff": seal_meta.get("tamper_diff"),
                "payload_sha256_before": seal_meta.get("payload_sha256_before"),
                "payload_sha256_after": seal_meta.get("payload_sha256_after"),
                "ciphertext_preview": meta.get("ciphertext_preview"),
                "ciphertext_full": env.ciphertext if env is not None else None,
                "signature_preview": env.signature[:80] if env is not None else None,
                "x25519_bytes": meta.get("x25519_bytes"),
                "mlkem_ct_bytes": meta.get("mlkem_ct_bytes"),
                "mldsa_sig_bytes": meta.get("mldsa_sig_bytes"),
                "ciphertext_bytes": meta.get("ciphertext_bytes"),
                "envelope_sha256": meta.get("envelope_sha256"),
                "total_wire_bytes": meta.get("total_wire_bytes"),
                "raw_envelope": meta.get("raw_envelope"),
                "alert_id": alert.get("alert_id") or alert.get("id"),
            },
        )
        state.audit.record_event(
            "comms.rejected",
            "account",
            actor,
            reason,
            case="CASE-" + actor,
            outcome="deny",
            details={"action": action},
        )
        raise HTTPException(403, reason)

    def trusted(db, ca, branch, action, actor):
        row = db.execute(
            "SELECT revoked FROM branches WHERE id=?", (branch,)
        ).fetchone()
        if not row or branch not in ca.keys:
            deny(action, "Unregistered branch", actor)
        if row[0]:
            deny(action, "Branch revoked", actor)
        if not ca.describe(branch)["cert_verified"]:
            deny(action, "Invalid branch certificate", actor)

    def verify(ca, env, action, *, kind="denied", seal_meta=None):
        expected_fp = (
            ca.describe(env.from_branch)["fingerprints"]["sign"]
            if env.from_branch in ca.keys
            else None
        )
        try:
            if action == "messages":
                return crypto.verify_signature(ca, env)
            return crypto.unseal(ca, env)
        except InvalidSignature:
            deny(
                action,
                "Signature rejected · altered message or untrusted signer",
                env.sender_actor,
                kind=kind,
                env=env,
                expected_fp=expected_fp,
                seal_meta=seal_meta,
            )
        except (ValueError, InvalidTag, KeyError):
            deny(
                action,
                "Invalid encrypted envelope",
                env.sender_actor,
                kind=kind,
                env=env,
                expected_fp=expected_fp,
                seal_meta=seal_meta,
            )

    @router.get("/branches")
    def branches():
        with storage.transaction() as (db, ca):
            return [
                dict(
                    **ca.describe(branch),
                    status="revoked" if revoked else "active",
                    algorithms=crypto.SUITE,
                )
                for branch, revoked in db.execute("SELECT * FROM branches")
            ]

    @router.post("/branches/{branch_id}/revoke", dependencies=protected)
    @router.post("/branches/{branch_id}/trust", dependencies=protected)
    def set_trust(
        branch_id: str, request: Request, x_admin_actor: str | None = Header(None)
    ):
        revoke = request.url.path.endswith("/revoke")
        with storage.transaction() as (db, ca):
            if branch_id not in ca.keys:
                raise HTTPException(404, "Unknown branch")
            if not revoke and not ca.describe(branch_id)["cert_verified"]:
                deny("trust", "Invalid branch certificate")
            db.execute("UPDATE branches SET revoked=? WHERE id=?", (revoke, branch_id))
            state.audit.record_event(
                "branch.revoke" if revoke else "branch.trust",
                "branch",
                branch_id,
                "Branch revoked" if revoke else "Branch trusted",
            )
            return {
                "branch_id": branch_id,
                "status": "revoked" if revoke else "active",
                "admin_actor": x_admin_actor,
            }

    def accept(item, action, strict):
        actor = item.sender_actor
        with storage.transaction() as (db, ca):
            for branch in (item.from_branch, item.to_branch):
                trusted(db, ca, branch, action, actor)
            profile = state.profiles.get(
                actor, state.directory.get(actor, FALLBACK_DIRECTORY.get(actor))
            )
            if profile is None:
                deny(action, "Unknown directory account", actor)
            if state.api_store().is_quarantined(actor):
                deny(action, "Sender quarantined", actor)
            if strict and profile.get("leaver"):
                deny(action, "Sender departed", actor)
            seal_meta = {}
            env = (
                crypto.seal(ca, item, meta_out=seal_meta)
                if isinstance(item, Send)
                else item
            )
            expected_fp = (
                ca.describe(env.from_branch)["fingerprints"]["sign"]
                if env.from_branch in ca.keys
                else None
            )
            if abs(int(time.time()) - env.ts) > 300:
                deny(
                    action,
                    "Timestamp outside 300 second window",
                    actor,
                    kind="stale",
                    env=env,
                    expected_fp=expected_fp,
                    seal_meta=seal_meta,
                )
            if db.execute(
                "SELECT 1 FROM seen_nonces WHERE nonce=?", (env.nonce,)
            ).fetchone():
                deny(
                    action,
                    "Replay rejected · nonce already used",
                    actor,
                    kind="replay",
                    env=env,
                    expected_fp=expected_fp,
                    seal_meta=seal_meta,
                )
            reject_kind = "denied"
            if isinstance(item, Send):
                if item.simulate_tamper:
                    reject_kind = "tampered"
                elif item.simulate_rogue:
                    reject_kind = "rogue"
            verify(ca, env, action, kind=reject_kind, seal_meta=seal_meta)
            try:
                store.insert(db, env)
            except sqlite3.IntegrityError:
                deny(action, "Duplicate message", actor, kind="replay", env=env)
            return crypto.describe(env)

    @router.post("/send", dependencies=protected)
    def send(item: Send):
        return accept(item, "send", item.strict_ad_lifecycle)

    state.send_reference = send

    @router.post("/relay", dependencies=protected)
    def relay(item: crypto.Envelope, strict_ad_lifecycle: bool = False):
        return accept(item, "relay", strict_ad_lifecycle)

    @router.get("/messages")
    def messages():
        with storage.transaction() as (db, ca):
            results = []
            for env in store.inbox(db):
                verify(ca, env, "messages")
                results.append(crypto.describe(env))
            return results

    @router.get("/rejected")
    def rejected():
        return store.list_rejected(storage.rejected_path)

    @router.delete("/messages", dependencies=protected)
    def clear():
        with storage.transaction() as (db, _):
            count = db.execute("DELETE FROM messages").rowcount
            db.execute("DELETE FROM seen_nonces")
        cleared_rejected = store.clear_rejected(storage.rejected_path)
        return {"cleared": count, "cleared_rejected": cleared_rejected}

    @router.post("/messages/{msg_id}/decrypt", dependencies=protected)
    def decrypt(msg_id: str, item: Recipient, response: Response):
        response.headers["Cache-Control"] = "no-store"
        with storage.transaction() as (db, ca):
            row = db.execute(
                "SELECT envelope FROM messages WHERE id=?", (msg_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "Message not found")
            env = crypto.Envelope.model_validate_json(row[0])
            if env.msg_id != msg_id or env.to_branch != item.as_branch:
                deny("decrypt", "Recipient branch mismatch")
            for branch in (env.from_branch, env.to_branch):
                trusted(db, ca, branch, "decrypt", env.sender_actor)
            return verify(ca, env, "decrypt")

    return router
