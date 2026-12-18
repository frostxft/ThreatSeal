import hashlib
import json
import os
import time
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.main import create_app

BASE = "/v1/comms"
PAYLOAD = {
    "from_branch": "SCRANTON",
    "to_branch": "STAMFORD",
    "sender_actor": "FBA0348",
    "subject": "Private dispatch 83194",
    "body": "Confidential transfer Δ 28149",
}


class CommsTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, THREATSEAL_API_KEY=""))
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.app = create_app(self.folder / "missing.sqlite")
        self.client = self.enterContext(TestClient(self.app))

    def send(self, status=200, **fields):
        r = self.client.post(BASE + "/send", json={**PAYLOAD, **fields})
        self.assertEqual(r.status_code, status, r.text[:100])
        return r.json()

    def decrypt(self, message, branch="STAMFORD"):
        return self.client.post(
            BASE + "/messages/" + message["msg_id"] + "/decrypt",
            json={"as_branch": branch},
        )

    def test_wire_privacy_and_recipient(self):
        message = self.send()
        rows = self.client.get(BASE + "/messages")
        self.assertEqual(rows.json(), [message])
        for key in ("subject", "body"):
            for data in (rows.content, (self.folder / "comms.sqlite").read_bytes()):
                self.assertNotIn(PAYLOAD[key].encode(), data)
        self.assertEqual(
            [message[k] for k in ("x25519_bytes", "mlkem_ct_bytes", "mldsa_sig_bytes")],
            [32, 1088, 3309],
        )
        wire = json.dumps(
            message["raw_envelope"], sort_keys=True, separators=(",", ":")
        ).encode()
        self.assertEqual(len(wire), message["total_wire_bytes"])
        self.assertEqual(hashlib.sha256(wire).hexdigest(), message["envelope_sha256"])
        self.assertEqual(self.decrypt(message, "CORPORATE").status_code, 403)
        r = self.decrypt(message)
        self.assertEqual(r.headers["cache-control"], "no-store")
        self.assertEqual(r.json(), {k: PAYLOAD[k] for k in ("subject", "body")})
        self.assertEqual((self.folder / "comms-keys.json").stat().st_mode & 0o077, 0)

    def test_modified_and_untrusted_signatures_alert(self):
        for count, flag in enumerate(("simulate_tamper", "simulate_rogue"), 1):
            self.assertIn("Signature", self.send(403, **{flag: True})["detail"])
            self.assertEqual(
                self.client.get("/v1/api-sec/summary").json()["high"], count
            )
        self.assertEqual(self.client.get(BASE + "/messages").json(), [])
        self.assertNotIn(
            PAYLOAD["subject"].encode(), (self.folder / "api-sec.sqlite").read_bytes()
        )

    def test_revoke_restore(self):
        message = self.send()
        for branch in ("SCRANTON", "STAMFORD"):
            url = BASE + "/branches/" + branch
            self.assertEqual(self.client.post(url + "/revoke").status_code, 200)
            self.send(403)
            self.assertEqual(self.decrypt(message).status_code, 403)
            self.assertEqual(self.client.post(url + "/trust").status_code, 200)
            self.assertEqual(self.decrypt(message).status_code, 200)
            self.send()

    def test_relay_and_freshness(self):
        env = self.send()["raw_envelope"]

        def relay(**changes):
            return self.client.post(BASE + "/relay", json={**env, **changes})

        self.assertIn("Replay", relay().json()["detail"])
        self.assertEqual(relay().status_code, 403)
        self.client.delete(BASE + "/messages")
        for delta in (-400, 400):
            self.assertIn(
                "Timestamp", relay(ts=int(time.time()) + delta).json()["detail"]
            )
        self.assertEqual(relay(to_branch="NASHUA").status_code, 403)
        self.assertEqual(relay(extra=True).status_code, 422)
        self.assertEqual(relay().status_code, 200)

    def test_directory_and_quarantine(self):
        self.send(403, sender_actor="UNKNOWN")
        self.send(403, from_branch="UNKNOWN")
        self.app.state.profiles["FBA0348"] = {"leaver": True}
        self.send(403, strict_ad_lifecycle=True)
        self.send()
        self.app.state.api_store().set_quarantine("FBA0348", "Review")
        self.assertIn("quarantined", self.send(403)["detail"])

    def test_certificate_and_key_gate(self):
        rows = self.client.get(BASE + "/branches").json()
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(b["cert_verified"] for b in rows))
        with patch.dict(os.environ, THREATSEAL_API_KEY="test"):
            self.send(401)
            self.assertEqual(self.client.delete(BASE + "/messages").status_code, 401)
            self.assertEqual(
                self.client.post(
                    BASE + "/send", json=PAYLOAD, headers={"X-Sentinel-Key": "test"}
                ).status_code,
                200,
            )
        path = self.folder / "comms-keys.json"
        data = json.loads(path.read_text())
        data["branches"]["SCRANTON"]["cert_signature"] = data["branches"]["NASHUA"][
            "cert_signature"
        ]
        path.write_text(json.dumps(data))
        self.assertIn("certificate", self.send(403)["detail"])

    def test_email_digest(self):
        body = "Confidential test content"
        result = self.client.post(
            "/v1/email/analyze",
            json={"raw_eml": "From: user@dtaa.com\nSubject: Meeting\n\n" + body},
        ).json()
        self.assertIsNone(result.get("body_preview"))
        self.assertEqual(result["body_length"], len(body))
        self.assertEqual(
            result["body_sha256"], hashlib.sha256(body.encode()).hexdigest()
        )
