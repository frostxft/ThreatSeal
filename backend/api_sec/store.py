"""Isolated SQLite storage for API security events, alerts, and sensitive file hashes."""

import json
import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path
from threading import Lock

from .file_hash import normalize_hash
from .models import ApiEvent, utc_now_iso
from .policy import ApiSecPolicy, SensitiveFile

_SCHEMA = """
create table if not exists api_events (
    id text primary key,
    ts text not null,
    actor text not null,
    method text not null,
    endpoint text not null,
    object_id text,
    token_owner text,
    object_owner text,
    status integer not null,
    device_fingerprint text,
    file_hash text,
    file_name text,
    source_ip text,
    user_agent text,
    tenant_id text,
    object_tenant_id text,
    raw_http text,
    synthetic integer not null,
    scenario text
);
create index if not exists idx_api_events_ts on api_events(ts);
create index if not exists idx_api_events_actor_ts on api_events(actor, ts);

create table if not exists api_alerts (
    id text primary key,
    event_id text not null,
    ts text not null,
    actor text not null,
    verdict text not null,
    score integer not null,
    raw_score integer not null,
    synthetic integer not null,
    scenario text,
    categories_json text not null,
    payload_json text not null
);
create index if not exists idx_api_alerts_ts on api_alerts(ts);
create index if not exists idx_api_alerts_actor_ts on api_alerts(actor, ts);
create index if not exists idx_api_alerts_verdict on api_alerts(verdict);

create table if not exists sensitive_files (
    sha256 text primary key,
    name text not null,
    classification text not null,
    owner text not null,
    description text not null default '',
    created_at text not null
);

create table if not exists quarantine_audit(
    id integer primary key autoincrement, actor text not null, action text not null,
    reason text not null, admin_actor text, admin_name text, admin_role text, ts text not null
);
create index if not exists quarantine_history on quarantine_audit(actor,id);
create table if not exists quarantined_actors (
    actor text primary key,
    reason text not null,
    quarantined_at text not null,
    active integer not null default 1
);
"""


def _row_to_event(row: sqlite3.Row) -> dict:
    data = dict(row)
    if data.get("mfa_verified") is not None:
        data["mfa_verified"] = bool(data["mfa_verified"])
    data["synthetic"] = bool(data["synthetic"])
    return data


def _matches_query(alert: dict, query: str) -> bool:
    matched_name = (alert.get("matched_file") or {}).get("name") or ""
    haystack = " ".join(
        str(alert.get(key) or "")
        for key in (
            "id",
            "event_id",
            "actor",
            "display_name",
            "method",
            "endpoint",
            "object_id",
            "top_reason",
            "file_name",
            "scenario",
            "device_fingerprint",
        )
    )
    return query in f"{haystack} {matched_name}".casefold()


class ApiSecStore:
    """Thread-safe SQLite store (WAL mode) isolated from the CERT snapshot DB."""

    def __init__(self, db_path: Path, policy: ApiSecPolicy) -> None:
        self.db_path = Path(db_path)
        self.policy = policy
        self._lock = Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        now = utc_now_iso()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("pragma journal_mode=WAL")
            conn.execute("pragma synchronous=NORMAL")
            conn.executescript(_SCHEMA)
            conn.execute("begin immediate")
            columns = {
                r[1] for r in conn.execute("pragma table_info(quarantined_actors)")
            }
            for name in (
                "quarantined_by",
                "quarantined_by_name",
                "quarantined_by_role",
            ):
                if name not in columns:
                    conn.execute(
                        f"alter table quarantined_actors add column {name} text"
                    )
            existing = {row[1] for row in conn.execute("pragma table_info(api_events)")}
            for field, kind in {
                "pc": "text",
                "response_bytes": "integer",
                "mfa_verified": "integer",
                "payload_sha256": "text",
            }.items():
                if field not in existing:
                    conn.execute(f"alter table api_events add column {field} {kind}")
            conn.executemany(
                """
                insert or ignore into sensitive_files
                    (sha256, name, classification, owner, description, created_at)
                values (?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        item.sha256,
                        item.name,
                        item.classification,
                        item.owner,
                        item.description,
                        now,
                    )
                    for item in self.policy.sensitive_files
                ],
            )
            conn.commit()

    def registry(self) -> dict[str, dict]:
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                "select sha256, name, classification, owner, description, created_at from sensitive_files"
            ).fetchall()
        return {row["sha256"]: dict(row) for row in rows}

    def list_hashes(self) -> list[dict]:
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                """
                select sha256, name, classification, owner, description, created_at
                from sensitive_files
                order by lower(name), sha256
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def add_hash(self, entry: dict | SensitiveFile) -> dict:
        data = entry.model_dump() if isinstance(entry, SensitiveFile) else dict(entry)
        digest = normalize_hash(data.get("sha256"))
        if not digest:
            raise ValueError("sha256 must be a valid 64-character hexadecimal digest")
        name = str(data.get("name") or "").strip()
        classification = str(data.get("classification") or "").strip()
        owner = str(data.get("owner") or "").strip()
        description = str(data.get("description") or "").strip()
        if not name or not classification or not owner:
            raise ValueError("name, classification, and owner are required")
        created_at = utc_now_iso()
        record = {
            "sha256": digest,
            "name": name,
            "classification": classification,
            "owner": owner,
            "description": description,
            "created_at": created_at,
        }
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                insert or replace into sensitive_files
                    (sha256, name, classification, owner, description, created_at)
                values (?, ?, ?, ?, ?, ?)
                """,
                (digest, name, classification, owner, description, created_at),
            )
            conn.commit()
        return record

    def recent_events(self, limit: int = 500) -> list[dict]:
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                """
                select * from (
                    select * from api_events
                    where julianday(ts)<=julianday('now','+1 day')
                    order by julianday(ts) desc, rowid desc
                    limit ?
                )
                order by julianday(ts) asc
                """,
                (max(1, int(limit)),),
            ).fetchall()
        return [_row_to_event(row) for row in rows]

    def volume_history(self, event: ApiEvent) -> list[dict]:
        """Keep the actor window complete even on a busy host or historical replay."""
        seconds = max(
            self.policy.bulk_egress_window_seconds,
            self.policy.over_query_window_seconds,
        )
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(
                """select id, actor, ts, status, response_bytes, object_id, scenario
                   from api_events where actor=? and synthetic=? and
                   unixepoch(ts) between unixepoch(?) - ? and unixepoch(?)""",
                (event.actor, event.synthetic, event.ts, seconds, event.ts),
            )
            return [dict(row) for row in rows]

    def record(self, event: ApiEvent, alert: dict) -> dict:
        with self._lock, closing(self._connect()) as conn:
            conn.execute(
                """
                insert or replace into api_events (
                    id, ts, actor, method, endpoint, object_id, token_owner,
                    object_owner, status, device_fingerprint, file_hash, file_name,
                    source_ip, user_agent, tenant_id, object_tenant_id, raw_http,
                    synthetic, scenario, pc,response_bytes,mfa_verified,payload_sha256
                ) values (?,?,?,?,?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.id,
                    event.ts,
                    event.actor,
                    event.method,
                    event.endpoint,
                    event.object_id,
                    event.token_owner,
                    event.object_owner,
                    event.status,
                    event.device_fingerprint,
                    normalize_hash(event.file_hash) or event.file_hash,
                    event.file_name,
                    event.source_ip,
                    event.user_agent,
                    event.tenant_id,
                    event.object_tenant_id,
                    alert.get("raw_http"),
                    1 if event.synthetic else 0,
                    event.scenario,
                    event.pc,
                    event.response_bytes,
                    event.mfa_verified,
                    event.payload_sha256,
                ),
            )
            conn.execute(
                """
                insert or replace into api_alerts (
                    id, event_id, ts, actor, verdict, score, raw_score,
                    synthetic, scenario, categories_json, payload_json
                ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["id"],
                    alert["event_id"],
                    alert["ts"],
                    alert["actor"],
                    alert["verdict"],
                    alert["score"],
                    alert["raw_score"],
                    1 if alert.get("synthetic") else 0,
                    alert.get("scenario"),
                    json.dumps(alert.get("categories") or []),
                    json.dumps(alert),
                ),
            )
            conn.commit()
        return alert

    def list_alerts(
        self,
        q: str = "",
        verdict: str | None = None,
        category: str | None = None,
        actor: str | None = None,
        limit: int = 50,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[object] = []
        if verdict:
            clauses.append("verdict = ?")
            params.append(verdict)
        if actor:
            clauses.append("lower(actor) = lower(?)")
            params.append(actor.strip())
        where = f"where {' and '.join(clauses)}" if clauses else ""
        sql = f"select payload_json from api_alerts {where} order by raw_score desc, ts desc, id asc"
        query = q.strip().casefold()
        cap = max(1, int(limit))
        if not query and not category:
            sql += " limit ?"
            params.append(cap)
        results = []
        with self._lock, closing(self._connect()) as conn:
            rows = conn.execute(sql, params)
            for row in rows:
                alert = json.loads(row["payload_json"])
                if category and category not in (alert.get("categories") or ()):
                    continue
                if query and not _matches_query(alert, query):
                    continue
                results.append(alert)
                if len(results) >= cap:
                    break
        return results

    def get_alert(self, alert_id: str) -> dict | None:
        with self._lock, closing(self._connect()) as conn:
            row = conn.execute(
                "select payload_json from api_alerts where id = ?", (alert_id,)
            ).fetchone()
        return json.loads(row["payload_json"]) if row else None

    def actor_alerts(self, actor: str) -> list[dict]:
        return self.list_alerts(actor=actor, limit=100)

    def clear_simulated(self) -> int:
        with self._lock, closing(self._connect()) as conn:
            alerts_deleted = conn.execute(
                "delete from api_alerts where synthetic = 1"
            ).rowcount
            conn.execute("delete from api_events where synthetic = 1")
            conn.commit()
        return int(alerts_deleted)

    @staticmethod
    def _current(conn, actor):
        row = conn.execute(
            "select * from quarantined_actors where actor=? and active=1", (actor,)
        ).fetchone()
        return {**row, "active": True} if row else None

    def is_quarantined(self, actor: str) -> dict | None:
        with self._lock, closing(self._connect()) as conn:
            return self._current(conn, actor.strip().upper())

    def list_quarantined(self) -> list[dict]:
        with self._lock, closing(self._connect()) as conn:
            return [
                {**r, "active": True}
                for r in conn.execute(
                    "select * from quarantined_actors where active=1 order by quarantined_at desc"
                )
            ]

    def quarantine_status(self, actor):
        key = actor.strip().upper()
        with self._lock, closing(self._connect()) as conn:
            conn.execute("begin")
            current = self._current(conn, key)
            history = [
                dict(r)
                for r in conn.execute(
                    "select * from quarantine_audit where actor=? order by id desc",
                    (key,),
                )
            ]
        return {
            "actor": key,
            "active": bool(current),
            "current": current,
            "history": history,
        }

    @staticmethod
    def _audit(conn, key, action, reason, admin, now):
        conn.execute(
            """insert into quarantine_audit
            (actor,action,reason,admin_actor,admin_name,admin_role,ts)
            values(?,?,?,?,?,?,?)""",
            (key, action, reason, *admin, now),
        )

    def set_quarantine(self, actor: str, reason: str, admin=("analyst",) * 3) -> dict:
        key = actor.strip().upper()
        reason = reason.strip() or "Quarantined by analyst"
        with self._lock, closing(self._connect()) as conn, conn:
            now = utc_now_iso()
            conn.execute(
                """
                insert into quarantined_actors (actor,reason,quarantined_at,active,
                    quarantined_by,quarantined_by_name,quarantined_by_role)
                values (?,?,?,1,?,?,?)
                on conflict(actor) do update set
                    reason=excluded.reason, quarantined_at=excluded.quarantined_at,
                    quarantined_by=excluded.quarantined_by,
                    quarantined_by_name=excluded.quarantined_by_name,
                    quarantined_by_role=excluded.quarantined_by_role, active=1
                """,
                (key, reason, now, *admin),
            )
            self._audit(conn, key, "quarantine", reason, admin, now)
            return self._current(conn, key)

    def release_quarantine(self, actor: str, admin=("analyst",) * 3) -> bool:
        key = actor.strip().upper()
        with self._lock, closing(self._connect()) as conn, conn:
            changed = conn.execute(
                "update quarantined_actors set active=0 where actor=? and active=1",
                (key,),
            ).rowcount
            reason = "Access restored" if changed else "No active quarantine"
            self._audit(conn, key, "release", reason, admin, utc_now_iso())
            return changed > 0

    def summary(self) -> dict:
        with self._lock, closing(self._connect()) as conn:
            total_events = conn.execute("select count(*) from api_events").fetchone()[0]
            rows = conn.execute(
                "select verdict, synthetic, count(*), max(ts) from api_alerts group by verdict, synthetic"
            ).fetchall()
            categories = dict(
                conn.execute("""
                select j.value,count(*) from api_alerts a,json_each(a.categories_json) j
                group by j.value order by j.value""")
            )
            registered_hashes = conn.execute(
                "select count(*) from sensitive_files"
            ).fetchone()[0]
            quarantined_count = conn.execute(
                "select count(*) from quarantined_actors where active = 1"
            ).fetchone()[0]

        verdicts = Counter({"high": 0, "medium": 0, "low": 0})
        simulated = 0
        latest_ts: str | None = None
        for verdict, synthetic, count, ts in rows:
            verdicts[verdict] += count
            if synthetic:
                simulated += count
            if latest_ts is None or ts > latest_ts:
                latest_ts = ts

        total_alerts = sum(verdicts.values())
        return {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "high": verdicts["high"],
            "medium": verdicts["medium"],
            "low": verdicts["low"],
            "by_verdict": dict(verdicts),
            "by_category": dict(sorted(categories.items())),
            "simulated_alerts": simulated,
            "live_alerts": total_alerts - simulated,
            "registered_hashes": registered_hashes,
            "quarantined_count": quarantined_count,
            "latest_ts": latest_ts,
        }
