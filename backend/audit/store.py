"""Signed audit records and transactional case custody."""

import json
import logging
import sqlite3
from contextlib import closing, contextmanager
from contextvars import ContextVar
from threading import RLock

from cryptography.exceptions import InvalidSignature
from fastapi import HTTPException

from ..api_sec.models import utc_now_iso
from ..comms.crypto import canonical, decode, encode
from ..exports import digest

client = ContextVar("audit_client", default=(None, None, None))
ANON = ("anonymous_viewer", "Anonymous viewer", "viewer")

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS audit_events(
seq INTEGER PRIMARY KEY, ts_utc TEXT, event_type TEXT, actor_id TEXT, actor_name TEXT,
actor_role TEXT,target_type TEXT,target_id TEXT,case_id TEXT,outcome TEXT,
summary TEXT,details_json TEXT,client_ip TEXT,user_agent TEXT,prev_sha256 TEXT,
entry_sha256 TEXT,ml_dsa_65_sig TEXT);
CREATE TABLE IF NOT EXISTS case_custody(actor TEXT PRIMARY KEY,case_id TEXT,status TEXT,
custodian_id TEXT,custodian_name TEXT,custodian_role TEXT,claimed_at_utc TEXT,updated_at_utc TEXT);
CREATE TABLE IF NOT EXISTS case_custody_history(id INTEGER PRIMARY KEY,actor TEXT,
case_id TEXT,ts_utc TEXT,action TEXT,from_custodian TEXT,to_custodian TEXT,status_after TEXT,
note TEXT,performed_by TEXT,performed_by_name TEXT);
"""


def current(db, actor):
    row = db.execute("SELECT * FROM case_custody WHERE actor=?", (actor,)).fetchone()
    return (
        dict(row)
        if row
        else {
            "actor": actor,
            "case_id": "CASE-" + actor,
            "status": "unassigned",
            "custodian_id": None,
            "custodian_name": None,
            "custodian_role": None,
            "claimed_at_utc": None,
            "updated_at_utc": None,
        }
    )


def history(db, actor):
    return [
        dict(r)
        for r in db.execute(
            "SELECT * FROM case_custody_history WHERE actor=? ORDER BY id", (actor,)
        )
    ]


def events(db, limit=100, **filters):
    terms = []
    args = []
    for key, value in filters.items():
        if not value:
            continue
        if key == "event_type":
            terms.append("(event_type=? OR instr(event_type,? || '.')=1)")
            args.extend([value, value])
        else:
            assert key in {"actor_id", "target_id", "case_id", "outcome"}
            terms.append(key + "=?")
            args.append(value)
    sql = (
        "SELECT * FROM audit_events WHERE "
        + (" AND ".join(terms) or "1")
        + " ORDER BY seq DESC LIMIT ?"
    )
    return [dict(r) for r in db.execute(sql, (*args, limit))]


class Ledger:
    def __init__(self, path, authority):
        self.path = path
        self.ca = authority
        self.lock = RLock()
        self.fingerprint = digest(authority.root.public_bytes_raw())
        with closing(sqlite3.connect(path)) as db:
            db.executescript(SCHEMA)

    @contextmanager
    def transaction(self, write=False):
        with self.lock, closing(sqlite3.connect(self.path)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db

    def append(
        self,
        db,
        event,
        target_type,
        target,
        summary,
        *,
        who=None,
        case=None,
        outcome="info",
        details=None,
    ):
        admin, ip, agent = client.get()
        actor, name, role = who or admin or ANON
        last = db.execute(
            "SELECT seq,entry_sha256 FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        row = {
            "seq": last[0] + 1 if last else 1,
            "ts_utc": utc_now_iso(),
            "event_type": event,
            "actor_id": actor,
            "actor_name": name,
            "actor_role": role,
            "target_type": target_type,
            "target_id": target,
            "case_id": case,
            "outcome": outcome,
            "summary": summary,
            "details_json": canonical(details or {}).decode(),
            "client_ip": ip,
            "user_agent": agent,
            "prev_sha256": last[1] if last else None,
        }
        checksum = digest(canonical(row))
        db.execute(
            "INSERT INTO audit_events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (*row.values(), checksum, encode(self.ca.sign_digest(checksum))),
        )
        return checksum

    def record_event(self, *args, **kwargs):
        try:
            with self.transaction(True) as db:
                return self.append(db, *args, **kwargs)
        except Exception:
            logging.getLogger(__name__).exception("Unable to append forensic event")
            return None

    def verify(self, db):
        result = {
            "ok": True,
            "checked_count": 0,
            "head_sha256": None,
            "root_fingerprint": self.fingerprint,
            "first_broken_seq": None,
            "error": None,
        }
        for index, record in enumerate(
            db.execute("SELECT * FROM audit_events ORDER BY seq"), 1
        ):
            row = dict(record)
            try:
                sig = decode(row.pop("ml_dsa_65_sig"), 3309)
                checksum = row.pop("entry_sha256")
                if (
                    row["seq"] != index
                    or row["prev_sha256"] != result["head_sha256"]
                    or digest(canonical(row)) != checksum
                ):
                    raise ValueError
                self.ca.root.verify(sig, bytes.fromhex(checksum))
            except (InvalidSignature, ValueError, TypeError):
                result.update(
                    ok=False,
                    first_broken_seq=index,
                    error="Invalid sequence, digest or root signature",
                )
                break
            result.update(checked_count=index, head_sha256=checksum)
        return result

    def change(self, db, actor, action, who, note="", assignee=None, status=None):
        row = current(db, actor)
        old = row["custodian_id"]
        ts = utc_now_iso()
        if action == "claim" and old:
            raise HTTPException(409, "Case already claimed")
        if action not in ("claim", "export") and (not old or old != who[0]):
            raise HTTPException(403, "Only the current custodian may change this case")
        if assignee:
            if old == assignee[0]:
                raise HTTPException(422, "Choose a different custodian")
            row.update(
                custodian_id=assignee[0],
                custodian_name=assignee[1],
                custodian_role=assignee[2],
                claimed_at_utc=ts,
            )
        if status:
            row["status"] = status
        row["updated_at_utc"] = ts
        db.execute(
            "INSERT OR REPLACE INTO case_custody VALUES(?,?,?,?,?,?,?,?)",
            tuple(row.values()),
        )
        cursor = db.execute(
            "INSERT INTO case_custody_history VALUES(NULL,?,?,?,?,?,?,?,?,?,?)",
            (
                actor,
                row["case_id"],
                ts,
                action,
                old,
                row["custodian_id"],
                row["status"],
                note,
                who[0],
                who[1],
            ),
        )
        entry = dict(
            db.execute(
                "SELECT * FROM case_custody_history WHERE id=?", (cursor.lastrowid,)
            ).fetchone()
        )
        self.append(
            db,
            "case." + action,
            "case",
            actor,
            "Custody " + action.replace("_", " "),
            who=who,
            case=row["case_id"],
            outcome="allow",
            details={"history": entry, "custody": row},
        )
        return row


def snapshot(db, actor):
    row = current(db, actor)
    chain = history(db, actor)
    related = events(db, -1, case_id=row["case_id"])
    changes = [
        json.loads(r["details_json"])
        for r in reversed(related)
        if r["event_type"]
        in {
            "case.claim",
            "case.transfer",
            "case.status_change",
            "case.note",
            "case.export",
        }
    ]
    if (
        [c["history"] for c in changes] != chain
        or (changes and changes[-1]["custody"] != row)
        or (not changes and row["updated_at_utc"])
    ):
        raise HTTPException(409, "Custody history disagrees with signed events")
    return {"custody": row, "custody_history": chain, "related_audit_events": related}
