"""Serialize trust changes and replay checks with message acceptance."""

import json
import sqlite3
from contextlib import closing, contextmanager

from .crypto import BRANCHES, Authority, Envelope, canonical


class Store:
    def __init__(self, folder):
        self.path = folder / "comms.sqlite"
        self.rejected_path = folder / "comms-rejected.sqlite"
        self.keys = folder / "comms-keys.json"

    @contextmanager
    def transaction(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "CREATE TABLE IF NOT EXISTS branches(id TEXT PRIMARY KEY, revoked INTEGER DEFAULT 0)"
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY, envelope BLOB NOT NULL)"
            )
            db.execute("CREATE TABLE IF NOT EXISTS seen_nonces(nonce TEXT PRIMARY KEY)")
            if not db.execute("SELECT 1 FROM branches").fetchone():
                db.executemany(
                    "INSERT INTO branches(id) VALUES(?)", [(b,) for b in BRANCHES]
                )
                create = True
            else:
                create = False
            yield db, Authority(self.keys, create)


def insert(db, env):
    db.execute("INSERT INTO seen_nonces VALUES(?)", (env.nonce,))
    db.execute(
        "INSERT INTO messages VALUES(?,?)", (env.msg_id, canonical(env.model_dump()))
    )


def inbox(db):
    return [
        Envelope.model_validate_json(row[0])
        for row in db.execute("SELECT envelope FROM messages ORDER BY rowid DESC")
    ]


def _rejected_conn(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.execute(
        "CREATE TABLE IF NOT EXISTS rejected("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL)"
    )
    return db


def record_rejected(path, entry):
    with closing(_rejected_conn(path)) as db, db:
        db.execute("INSERT INTO rejected(payload) VALUES(?)", (json.dumps(entry),))
        db.execute(
            "DELETE FROM rejected WHERE id NOT IN ("
            "SELECT id FROM rejected ORDER BY id DESC LIMIT 100)"
        )


def list_rejected(path, limit=25):
    if not path.exists():
        return []
    with closing(_rejected_conn(path)) as db:
        return [
            json.loads(row[0])
            for row in db.execute(
                "SELECT payload FROM rejected ORDER BY id DESC LIMIT ?", (limit,)
            )
        ]


def clear_rejected(path):
    if not path.exists():
        return 0
    with closing(_rejected_conn(path)) as db, db:
        return db.execute("DELETE FROM rejected").rowcount
