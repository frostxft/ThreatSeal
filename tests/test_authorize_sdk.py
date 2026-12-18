"""Unit tests for POST /v1/authorize, quarantine, and SentinelClient SDK."""

import io
import json
import os
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.main import create_app
from backend.policy import POLICY
from backend.sentinel_sdk import (
    SentinelAPIError,
    SentinelClient,
    SentinelError,
    hash_bytes,
    hash_file,
)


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

    @staticmethod
    def _bridge(client: TestClient, captured: list[dict] | None = None):
        def fake_urlopen(req, timeout=2.0):
            parsed = urllib.parse.urlsplit(req.full_url)
            path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            headers = dict(req.header_items())
            content = req.data if req.data is not None else None
            if captured is not None:
                captured.append(
                    {
                        "method": req.get_method(),
                        "path": path,
                        "headers": headers,
                        "body": json.loads(content.decode("utf-8")) if content else None,
                    }
                )
            resp = client.request(
                req.get_method(),
                path,
                content=content,
                headers=headers,
            )
            if resp.status_code >= 400:
                raise urllib.error.HTTPError(
                    req.full_url,
                    resp.status_code,
                    resp.reason_phrase,
                    resp.headers,
                    io.BytesIO(resp.content),
                )
            return _FakeHTTPResponse(resp.json())

        return fake_urlopen

    def test_sdk_authorize_extended_fields_and_fail_open(self):
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "absent.sqlite"
            with TestClient(create_app(db_path)) as client:
                captured: list[dict] = []
                ts = SentinelClient(
                    base_url="http://testserver",
                    api_key="test-key",
                    admin_actor="FBA0348",
                )
                with patch("urllib.request.urlopen", side_effect=self._bridge(client, captured)):
                    with self.assertRaises(SentinelError):
                        ts.authorize(
                            actor="FBA0348",
                            endpoint="/api/v1/export/customers.csv",
                            action="export",
                            response_bytes=48 * 1_048_576,
                            mfa_verified=False,
                            pc="PC-0001",
                            synthetic=True,
                        )
                    self.assertEqual(captured[-1]["headers"].get("X-sentinel-key"), "test-key")
                    self.assertEqual(captured[-1]["body"]["pc"], "PC-0001")
                    self.assertEqual(captured[-1]["body"]["response_bytes"], 48 * 1_048_576)
                    self.assertFalse(captured[-1]["body"]["mfa_verified"])

                    with self.assertRaises(SentinelError):
                        ts.authorize(
                            actor="FBA0348",
                            endpoint="/api/v1/treasury/transfer",
                            method="POST",
                            action="transfer",
                            payload_sha256="a" * 64,
                            expected_payload_sha256="b" * 64,
                            second_approver=None,
                            synthetic=True,
                        )

                    with self.assertRaises(SentinelError):
                        ts.authorize(
                            actor="FBA0348",
                            endpoint="/api/v1/treasury/transfer",
                            method="POST",
                            action="transfer",
                            mfa_verified=True,
                            second_approver="FBA0348",
                            synthetic=True,
                        )

                ts_open = SentinelClient(base_url="http://testserver", fail_open=True)
                with patch(
                    "urllib.request.urlopen",
                    side_effect=urllib.error.URLError("connection refused"),
                ):
                    res = ts_open.authorize(actor="FBA0348", endpoint="/api/v1/ping")
                    self.assertTrue(res["allowed"])
                    self.assertEqual(res["decision"], "fail_open")

    def test_sdk_protect_resolvers(self):
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "absent.sqlite"
            with TestClient(create_app(db_path)) as client:
                captured: list[dict] = []
                ts = SentinelClient(base_url="http://testserver")

                @ts.protect(
                    actor_param="user_id",
                    resource_param="job_id",
                    action="export",
                    method="POST",
                    endpoint_prefix="/api/v1/export",
                    size_resolver=lambda _: 48 * 1_048_576,
                    mfa_resolver=lambda job: job == "SAFE",
                    approver_resolver=lambda _: "JLM0364",
                )
                def run_export(user_id: str, job_id: str) -> str:
                    return f"EXPORTED {job_id}"

                with patch("urllib.request.urlopen", side_effect=self._bridge(client, captured)):
                    with self.assertRaises(SentinelError):
                        run_export("FBA0348", "UNSAFE")
                    body = captured[-1]["body"]
                    self.assertEqual(body["method"], "POST")
                    self.assertEqual(body["response_bytes"], 48 * 1_048_576)
                    self.assertFalse(body["mfa_verified"])
                    self.assertEqual(body["second_approver"], "JLM0364")

    def test_sdk_helper_methods_and_hashing(self):
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "absent.sqlite"
            sample_file = Path(tmp) / "sample.bin"
            sample_file.write_bytes(b"threatseal-sdk-test")
            expected_digest = hash_bytes(b"threatseal-sdk-test")
            self.assertEqual(hash_file(sample_file), expected_digest)

            with TestClient(create_app(db_path)) as client:
                captured: list[dict] = []
                ts = SentinelClient(base_url="http://testserver", admin_actor="FBA0348")
                with patch("urllib.request.urlopen", side_effect=self._bridge(client, captured)):
                    q = ts.quarantine("JLM0364", reason="SDK test block")
                    self.assertTrue(q["active"])
                    self.assertEqual(captured[-1]["headers"].get("X-admin-actor"), "FBA0348")

                    status = ts.quarantine_status("JLM0364")
                    self.assertTrue(status["active"])

                    rel = ts.release_quarantine("JLM0364", admin_actor="FBA0348")
                    self.assertTrue(rel["released"])

                    email = ts.analyze_email(
                        raw_eml=(
                            "From: CEO <ceo@dtaa-corp.com>\n"
                            "To: user@dtaa.com\n"
                            "Subject: Urgent wire\n\n"
                            "Please confirm immediately."
                        )
                    )
                    self.assertIn("verdict", email)

                    checked = ts.check_file_hash(sha256=expected_digest, file_name="sample.bin")
                    self.assertIn("matched", checked)

                    verified = ts.verify_exports()
                    self.assertIn("ok", verified)

                    with self.assertRaises(SentinelAPIError) as ctx:
                        ts.get_user("DOES_NOT_EXIST_999")
                    self.assertEqual(ctx.exception.status, 404)

    def test_optional_sentinel_api_key_enforcement(self):
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "absent.sqlite"
            with (
                patch.dict(os.environ, {"THREATSEAL_API_KEY": "secret-123"}),
                TestClient(create_app(db_path)) as client,
            ):
                payload = {
                    "actor": "FBA0348",
                    "endpoint": "/api/v1/vault/DOC-1",
                    "object_id": "DOC-1",
                    "object_owner": "FBA0348",
                    "synthetic": True,
                }
                self.assertEqual(client.post("/v1/authorize", json=payload).status_code, 401)
                self.assertEqual(
                    client.post("/v1/api-sec/authorize", json=payload).status_code, 401
                )
                self.assertEqual(client.get("/v1/api-sec/quarantine").status_code, 401)
                self.assertEqual(
                    client.post("/v1/api-sec/quarantine/JLM0364", json={"reason": "test"}).status_code,
                    401,
                )
                self.assertEqual(
                    client.delete("/v1/api-sec/quarantine/JLM0364").status_code, 401
                )

                bad = {"X-Sentinel-Key": "wrong"}
                self.assertEqual(
                    client.post("/v1/authorize", json=payload, headers=bad).status_code, 401
                )

                ts = SentinelClient(base_url="http://testserver", api_key="secret-123")
                with patch("urllib.request.urlopen", side_effect=self._bridge(client)):
                    ok = ts.authorize(**payload)
                    self.assertTrue(ok["allowed"])
                    q = ts.quarantine("JLM0364", reason="key test")
                    self.assertTrue(q["active"])
                    self.assertTrue(ts.quarantine_status("JLM0364")["active"])
                    self.assertTrue(ts.release_quarantine("JLM0364")["released"])
