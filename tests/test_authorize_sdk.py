"""Unit tests for POST /v1/authorize, quarantine, and SentinelClient SDK."""

import io
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.main import create_app
from backend.policy import POLICY
from backend.sentinel_sdk import SentinelClient, SentinelError


class _FakeHTTPResponse:
    def __init__(self, payload: dict):
        self._buf = io.BytesIO(json.dumps(payload).encode("utf-8"))

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class AuthorizeAndSDKTests(unittest.TestCase):
    def test_authorize_allows_benign_and_blocks_bola_in_enforce_mode(self):
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "absent.sqlite"
            with TestClient(create_app(db_path)) as client:
                ok = client.post(
                    "/v1/authorize",
                    json={
                        "actor": "FBA0348",
                        "endpoint": "/api/v1/vault/DOC-1",
                        "object_id": "DOC-1",
                        "object_owner": "FBA0348",
                        "synthetic": True,
                    },
                )
                self.assertEqual(ok.status_code, 200)
                ok_data = ok.json()
                self.assertTrue(ok_data["allowed"])
                self.assertEqual(ok_data["decision"], "allow")

                blocked = client.post(
                    "/v1/authorize",
                    json={
                        "actor": "JLM0364",
                        "endpoint": "/api/v1/vault/DOC-1",
                        "object_id": "DOC-1",
                        "object_owner": "FBA0348",
                        "synthetic": True,
                    },
                )
                self.assertEqual(blocked.status_code, 200)
                blocked_data = blocked.json()
                self.assertFalse(blocked_data["allowed"])
                self.assertEqual(blocked_data["decision"], "deny")
                self.assertIn(blocked_data["verdict"], {"medium", "high"})
                self.assertIsNotNone(blocked_data["alert_id"])

    def test_monitor_mode_logs_without_blocking(self):
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "absent.sqlite"
            with (
                patch.object(POLICY.api_sec, "enforcement_mode", "monitor"),
                TestClient(create_app(db_path)) as client,
            ):
                    res = client.post(
                        "/v1/authorize",
                        json={
                            "actor": "JLM0364",
                            "endpoint": "/api/v1/vault/DOC-1",
                            "object_id": "DOC-1",
                            "object_owner": "FBA0348",
                            "synthetic": True,
                        },
                    )
                    self.assertEqual(res.status_code, 200)
                    data = res.json()
                    self.assertTrue(data["allowed"])
                    self.assertEqual(data["decision"], "allow_monitored")

    def test_quarantine_cuts_access_until_released(self):
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "absent.sqlite"
            with TestClient(create_app(db_path)) as client:
                q = client.post(
                    "/v1/api-sec/quarantine/JLM0364",
                    json={"reason": "Suspected IDOR sweep"},
                )
                self.assertEqual(q.status_code, 200)
                self.assertTrue(q.json()["active"])

                denied = client.post(
                    "/v1/authorize",
                    json={
                        "actor": "JLM0364",
                        "endpoint": "/api/v1/users/JLM0364/profile",
                        "object_id": "JLM0364",
                        "object_owner": "JLM0364",
                        "synthetic": True,
                    },
                )
                self.assertFalse(denied.json()["allowed"])
                self.assertTrue(denied.json()["quarantined"])

                rel = client.delete("/v1/api-sec/quarantine/JLM0364")
                self.assertTrue(rel.json()["released"])

                allowed = client.post(
                    "/v1/authorize",
                    json={
                        "actor": "JLM0364",
                        "endpoint": "/api/v1/users/JLM0364/profile",
                        "object_id": "JLM0364",
                        "object_owner": "JLM0364",
                        "synthetic": True,
                    },
                )
                self.assertTrue(allowed.json()["allowed"])
                self.assertFalse(allowed.json()["quarantined"])

    def test_sentinel_sdk_decorator_cuts_execution_when_blocked(self):
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "absent.sqlite"
            with TestClient(create_app(db_path)) as client:
                executed = []
                ts = SentinelClient(base_url="http://testserver")

                @ts.protect(
                    actor_param="user_id",
                    resource_param="doc_id",
                    owner_resolver=lambda doc: "FBA0348",
                )
                def fetch_secret(user_id: str, doc_id: str) -> str:
                    executed.append((user_id, doc_id))
                    return "SECRET_DATA"

                def fake_urlopen(req, timeout=2.0):
                    body = json.loads(req.data.decode("utf-8"))
                    resp = client.post("/v1/authorize", json=body)
                    return _FakeHTTPResponse(resp.json())

                with patch("urllib.request.urlopen", side_effect=fake_urlopen):
                    self.assertEqual(fetch_secret("FBA0348", "DOC-1"), "SECRET_DATA")
                    self.assertEqual(len(executed), 1)
                    with self.assertRaises(SentinelError):
                        fetch_secret("JLM0364", "DOC-1")
                    self.assertEqual(len(executed), 1)
