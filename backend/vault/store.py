"""Signed metadata and domain-separated encrypted document contents."""

import json
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Literal
from uuid import uuid4

from fastapi import HTTPException
from pydantic import Field

from ..api_sec.models import utc_now_iso
from ..comms import crypto
from ..comms.store import Store
from ..exports import digest

SEEDS = (
    (
        "VAULT-EXEC-2026",
        "Q4 Executive Compensation",
        "restricted",
        "FBA0348",
        "CORPORATE",
        "Q4 executive compensation review. Approval required before distribution.",
    ),
    (
        "VAULT-PRICE-2026",
        "Client Pricing Matrix 2026",
        "confidential",
        "FBA0348",
        "CORPORATE",
        "2026 contract pricing. Standard paper $32 per carton. Volume rate $29.",
    ),
    (
        "VAULT-OPS-104",
        "Scranton Warehouse SOP",
        "internal",
        "RKD0604",
        "SCRANTON",
        "Verify the loading manifest and inspect each pallet before dispatch.",
    ),
    (
        "VAULT-IT-019",
        "Server Patch Checklist",
        "internal",
        "JLM0364",
        "STAMFORD",
        "Back up the server, verify the package and test rollback before patching.",
    ),
)
DOMAIN = b"vault-v1|"


class Upload(crypto.Strict):
    title: str = Field(min_length=1, max_length=128)
    file_name: str = Field(min_length=1, max_length=160, pattern=r"^[^/\\\x00-\x1f]+$")
    content_text: str = Field(min_length=1, max_length=65536)
    classification: Literal["internal", "confidential", "restricted"]
    owner_actor: str
    home_branch: str = "CORPORATE"
    allowed_actors: list[str] = Field(default_factory=list, max_length=100)
    allowed_roles: list[str] = Field(default_factory=list, max_length=100)
    require_dual_approval: bool = False


class Document(crypto.Route):
    subject: str
    body: str
    simulate_tamper: bool = False
    simulate_rogue: bool = False


class Vault:
    def __init__(self, folder: Path, state):
        self.path = folder / "vault.sqlite"
        self.state = state
        self.comms = Store(folder)

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def seed(self):
        with self.transaction() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS documents(doc_id TEXT PRIMARY KEY, metadata BLOB, envelope BLOB, signature BLOB)"
            )
            if not db.execute("SELECT 1 FROM documents").fetchone():
                for key, title, level, owner, branch, body in SEEDS:
                    self.create(
                        db,
                        Upload(
                            title=title,
                            file_name=key + ".txt",
                            classification=level,
                            owner_actor=owner,
                            home_branch=branch,
                            content_text=body,
                        ),
                        "seed",
                        key,
                    )
            for doc in self.list_docs(db):
                self.register(doc)

    def register(self, doc):
        api = self.state.api_store()
        if doc["content_sha256"] not in api.registry():
            api.add_hash(
                {
                    "sha256": doc["content_sha256"],
                    "name": doc["file_name"],
                    "owner": doc["owner_actor"],
                    "classification": doc["classification"],
                    "description": "Corporate vault " + doc["doc_id"],
                }
            )

    @contextmanager
    def trusted(self, branch):
        with self.comms.transaction() as (db, ca):
            row = db.execute(
                "SELECT revoked FROM branches WHERE id=?", (branch,)
            ).fetchone()
            if not row or row[0] or not ca.describe(branch)["cert_verified"]:
                raise HTTPException(403, "Home branch unavailable or untrusted")
            yield ca

    def create(self, db, item, creator, key=None):
        raw = item.content_text.encode()
        if len(raw) > 65536:
            raise HTTPException(413, "Maximum 64 KiB of UTF-8 text")
        key = key or "VAULT-" + uuid4().hex
        branch = item.home_branch
        doc = item.model_dump(exclude={"content_text"})
        doc.update(
            doc_id=key,
            created_at_utc=utc_now_iso(),
            created_by=creator,
            content_sha256=digest(raw),
            size_bytes=len(raw),
            pqc_suite=crypto.SUITE,
            require_dual_approval=item.require_dual_approval
            or item.classification == "restricted",
        )
        with self.trusted(branch) as ca:
            request = Document(
                from_branch=branch,
                to_branch=branch,
                sender_actor=item.owner_actor,
                subject=key,
                body=crypto.encode(raw),
            )
            envelope = crypto.seal(ca, request, domain=DOMAIN)
        self.save(db, doc, crypto.canonical(envelope.model_dump()))
        self.register(doc)
        return doc

    def save(self, db, doc, wire):
        metadata = crypto.canonical(doc)
        sig = self.state.audit.ca.sign_digest(digest(metadata))
        db.execute(
            "INSERT OR REPLACE INTO documents VALUES(?,?,?,?)",
            (doc["doc_id"], metadata, wire, sig),
        )

    def get(self, db, key):
        row = db.execute(
            "SELECT metadata,envelope,signature FROM documents WHERE doc_id=?", (key,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "Document not found")
        metadata, wire, sig = row
        self.state.audit.ca.root.verify(sig, bytes.fromhex(digest(metadata)))
        doc = json.loads(metadata)
        if doc["doc_id"] != key:
            raise ValueError("Mismatched document")
        return doc, wire

    def list_docs(self, db):
        return [
            self.get(db, k)[0]
            for (k,) in db.execute("SELECT doc_id FROM documents ORDER BY rowid")
        ]

    def linked(self, actor):
        with self.transaction() as db:
            return [
                {"doc_id": d["doc_id"], "content_sha256": d["content_sha256"]}
                for d in self.list_docs(db)
                if actor == d["owner_actor"] or actor in d["allowed_actors"]
            ]

    def read(self, doc, wire, tamper=False):
        env = crypto.Envelope.model_validate_json(wire)
        if tamper:
            raw = crypto.decode(env.ciphertext)
            env.ciphertext = crypto.encode(bytes([raw[0] ^ 1]) + raw[1:])
        with self.trusted(doc["home_branch"]) as ca:
            message = crypto.unseal(ca, env, domain=DOMAIN)
        raw = crypto.decode(message["body"])
        if message["subject"] != doc["doc_id"] or digest(raw) != doc["content_sha256"]:
            raise ValueError("Content mismatch")
        return raw.decode()
