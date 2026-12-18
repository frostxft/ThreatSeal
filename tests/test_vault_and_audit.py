import json
import os
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.comms.crypto import canonical, decode
from backend.exports import digest
from backend.main import create_app
from backend.vault.store import SEEDS

DOC = "/v1/vault/docs"
EXEC = DOC + "/VAULT-EXEC-2026"
PRICE = DOC + "/VAULT-PRICE-2026"
AUDIT = "/v1/audit"
CASE = AUDIT + "/custody/RKD0604"
ADMIN = {"X-Admin-Actor": "FBA0348"}
OTHER = {"X-Admin-Actor": "AMM0014"}
OK = {"actor": "FBA0348", "mfa_verified": True, "second_approver": "AMM0014"}


class Integration(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, THREATSEAL_API_KEY=""))
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.app = create_app(self.folder / "missing.sqlite")
        self.c = self.enterContext(TestClient(self.app))

    def post(self, url, payload=None, status=200, headers=None):
        r = self.c.post(url, json=payload, headers=headers)
        self.assertEqual(r.status_code, status, r.text[:200])
        return r.json()

    def test_seed_upload_and_dlp(self):
        self.app.state.vault.seed()
        self.assertEqual(len(self.c.get(DOC).json()), 4)
        text = "Sensitive test data · not for disk 839481"
        doc = self.post(
            DOC,
            {
                "title": "Brief",
                "file_name": "draft.txt",
                "content_text": text,
                "classification": "confidential",
                "owner_actor": "FBA0348",
            },
        )
        self.assertEqual(doc["content_sha256"], digest(text.encode()))
        self.assertIn(doc["content_sha256"], self.app.state.api_store().registry())
        self.assertNotIn(text.encode(), (self.folder / "vault.sqlite").read_bytes())
        url = DOC + "/" + doc["doc_id"]
        self.assertEqual(
            self.post(url + "/open", {"actor": "FBA0348"})["content_text"], text
        )
        with sqlite3.connect(self.folder / "vault.sqlite") as db:
            envelope = json.loads(
                db.execute(
                    "SELECT envelope FROM documents WHERE doc_id=?", (doc["doc_id"],)
                ).fetchone()[0]
            )
        self.post("/v1/comms/relay", envelope, 403)
        self.assertEqual(self.c.get("/v1/comms/messages").json(), [])

    def test_restricted_and_tamper(self):
        denied = self.post(EXEC + "/open", {"actor": "ARD0509"}, 403)
        self.assertTrue(self.app.state.api_store().get_alert(denied["alert_id"]))
        self.post(EXEC + "/open", {**OK, "second_approver": "fba0348"}, 403)
        self.post(EXEC + "/open", {**OK, "simulate_tamper": True}, 403)
        self.assertEqual(self.post(EXEC + "/open", OK)["content_text"], SEEDS[0][-1])
        self.assertEqual(self.post(EXEC + "/verify"), {"ok": True})
        message = self.post(
            EXEC + "/share", {"sender_actor": "FBA0348", "to_branch": "NASHUA"}
        )
        ref = self.post(
            "/v1/comms/messages/" + message["msg_id"] + "/decrypt",
            {"as_branch": "NASHUA"},
        )
        self.assertIn("VAULT-EXEC-2026", ref["body"])
        self.assertNotIn(SEEDS[0][-1], ref["body"])

    def test_step_up(self):
        self.app.state.ranking["RKD0604"] = {"score": 36.0}
        grant = {"grant_actor": "RKD0604"}
        self.post(PRICE + "/acl", grant, 422)
        self.post(PRICE + "/acl", grant, 403, {"X-Admin-Actor": "ARD0509"})
        self.post(PRICE + "/acl", grant, headers=ADMIN)
        r = self.post(PRICE + "/open", {"actor": "RKD0604"}, 403)
        self.assertTrue(r["risk_context"]["adaptive_step_up"])
        payload = {**OK, "actor": "RKD0604"}
        self.post(PRICE + "/open", payload)
        self.post(PRICE + "/acl", {"revoke_actor": "RKD0604"}, headers=ADMIN)
        self.post(PRICE + "/open", payload, 403)

    def test_chain_packet_and_hooks(self):
        self.post(
            AUDIT + "/session", {"event_type": "dashboard.sign_in"}, headers=ADMIN
        )
        self.post(CASE + "/claim", status=422)
        self.post(CASE + "/claim", status=422, headers={"X-Admin-Actor": "INVALID"})
        self.post(CASE + "/claim", headers=ADMIN)
        self.post(CASE + "/claim", status=409, headers=OTHER)
        self.post(
            CASE + "/transfer",
            {"to_actor": "AMM0014", "reason": "Handover"},
            headers=ADMIN,
        )
        self.post(
            CASE + "/status", {"status": "in_review", "note": "Checking"}, headers=OTHER
        )
        url = "/v1/api-sec/quarantine/FBA0348"
        self.post(url, {"reason": "Review"}, headers=OTHER)
        self.post(EXEC + "/open", OK, 403)
        self.c.delete(url, headers=OTHER)
        self.post(EXEC + "/open", OK)
        r = self.c.get(CASE + "/export", headers=OTHER)
        self.assertEqual(r.headers["X-Checksum-SHA256"], digest(r.content))
        data = r.json()
        self.assertEqual(canonical(data), r.content)
        sig = decode(data.pop("ml_dsa_65_signature"))
        checksum = data.pop("packet_sha256")
        self.assertEqual(checksum, digest(canonical(data)))
        self.app.state.audit.ca.root.verify(sig, bytes.fromhex(checksum))
        self.assertEqual(
            [x["action"] for x in data["custody_chain"]],
            ["claim", "transfer", "status_change", "export"],
        )
        kinds = {r["event_type"] for r in self.c.get(AUDIT + "/events").json()}
        self.assertTrue(
            {
                "dashboard.sign_in",
                "case.claim",
                "case.transfer",
                "case.status_change",
                "case.export",
                "access.quarantine",
                "access.release",
                "vault.open",
                "vault.deny",
            }
            <= kinds
        )
        self.assertTrue(self.c.get(AUDIT + "/verify").json()["ok"])
        with sqlite3.connect(self.folder / "audit.sqlite") as db:
            db.execute("UPDATE audit_events SET summary='edited' WHERE seq=1")
        check = self.c.get(AUDIT + "/verify").json()
        self.assertFalse(check["ok"])
        self.assertEqual(check["first_broken_seq"], 1)
        self.assertEqual(self.c.get(CASE + "/export").status_code, 409)

    def test_concurrency_and_posture(self):
        with ThreadPoolExecutor(6) as pool:
            list(
                pool.map(
                    lambda i: self.app.state.audit.record_event(
                        "dashboard.view", "dashboard", "cases", str(i)
                    ),
                    range(24),
                )
            )
        result = self.c.get("/v1/overview/posture").json()
        self.assertEqual(set(result), {"cp1", "cp2", "cp3", "cp4", "audit"})
        self.assertTrue(result["audit"]["ok"])
        self.assertEqual(result["audit"]["checked_count"], 24)
        with sqlite3.connect(self.folder / "audit.sqlite") as db:
            db.execute("UPDATE audit_events SET ml_dsa_65_sig='invalid' WHERE seq=10")
        self.assertEqual(self.c.get(AUDIT + "/verify").json()["first_broken_seq"], 10)
