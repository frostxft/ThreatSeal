import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.main import create_app


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.client = self.enterContext(
            TestClient(create_app(Path(temp.name) / "missing.db"))
        )

    def test_host_and_origin(self):
        for headers, status in [
            ({}, 200),
            ({"host": "foreign.invalid"}, 400),
            ({"origin": "https://foreign.invalid"}, 403),
            ({"sec-fetch-site": "cross-site"}, 403),
            ({"origin": "http://localhost:8080"}, 200),
            ({"host": "[::1]:8080", "origin": "https://[::1]"}, 200),
            ({"origin": "http://127.0.0.1:8080", "sec-fetch-site": "same-origin"}, 200),
        ]:
            with self.subTest(headers=headers):
                self.assertEqual(
                    self.client.get("/v1/summary", headers=headers).status_code, status
                )

    def test_log_error(self):
        with patch("backend.main.read_chain", side_effect=OSError("private path")):
            self.assertEqual(
                self.client.get("/v1/exports/verify").json()["error"],
                "Export log is unavailable",
            )

    def test_policy_paths(self):
        for path, code in [
            ("/api/v1//admin/export", "ad_role_violation"),
            ("/api/v1/%61dmin/export", "ad_role_violation"),
            ("//api/./v1/other/../admin/export", "ad_role_violation"),
            ("/%74ransfer", "dual_approval_missing"),
        ]:
            result = self.client.post(
                "/v1/authorize", json={"actor": "A", "endpoint": path, "record": False}
            ).json()
            self.assertFalse(result["allowed"])
            self.assertIn(code, [r["code"] for r in result["reasons"]])

    def test_success_and_names(self):
        from backend.api_sec.analyzer import analyze_event
        from backend.api_sec.file_hash import _basename
        from backend.api_sec.models import ApiEvent, canonical_target
        from backend.api_sec.policy import ApiSecPolicy

        self.assertEqual(_basename("dir/file.zip/"), "file.zip")
        self.assertEqual(canonical_target("//x/%2520?x=%61"), ("/x/%20", "x=a"))
        for status in (201, 204):
            e = ApiEvent(
                actor="abc",
                ts="2011-01-01T00:00:00Z",
                endpoint="/files/1",
                status=status,
                object_owner="ABC",
            )
            history = [
                {"actor": "ABC", "endpoint": "//files/2", "ts": e.ts, "status": 403}
            ] * 3
            signals = analyze_event(e, history, ApiSecPolicy(), {}, {})["reasons"]
            codes = {r["code"] for r in signals}
            self.assertIn("bola_403_to_200", codes)
            self.assertNotIn("bola_owner_mismatch", codes)

    def test_input_bounds(self):
        from backend.api_sec.analyzer import format_raw_http
        from backend.api_sec.bola import numeric_suffix
        from backend.api_sec.models import ApiEvent

        self.assertIsNone(numeric_suffix("1" * 200000 + "a"))
        self.assertIsNone(numeric_suffix("1" * 5000))
        event = ApiEvent(
            actor="A", endpoint="/x", ts="2010-01-01", user_agent="test\r\nZ: other\0"
        )
        self.assertIn("User-Agent: testZ: other", format_raw_http(event))
        for name in ["generate", "hashes"]:
            url = "/v1/api-sec/" + name
            self.assertEqual(
                self.client.post(url, content=b"x" * 262145).status_code, 413
            )
            self.assertEqual(self.client.post(url, json={}).status_code, 422)
            self.assertIn(
                "requestBody", self.client.app.openapi()["paths"][url]["post"]
            )
        self.assertEqual(
            self.client.post(
                "/v1/authorize",
                json={"actor": "A", "endpoint": "/", "object_id": "1" * 5000},
            ).status_code,
            422,
        )

    def test_utc_and_deep_json(self):
        from backend.api_sec.models import ApiEvent

        self.assertEqual(
            ApiEvent(ts="2011-01-01T01:00:00+01:00", actor="A", endpoint="/").ts,
            "2011-01-01T00:00:00Z",
        )
        self.assertEqual(
            self.client.post(
                "/v1/exports/verify-file", content=b"[" * 3000 + b"]" * 3000
            ).status_code,
            422,
        )

    def test_mail_limits_and_headers(self):
        from backend.phishing.lookalike import normalize
        from backend.phishing.parse import EmailInput, parse_email
        from backend.phishing.score import score_email
        from backend.policy import POLICY

        raw = (
            "From: a@example.org\nReply-To: a@example.org\nReply-To: b@gmail.com\n"
            "Return-Path: <a@example.org>\nReturn-Path: <b@other.org>\n"
            "To: a@example.org, a@example.org\n\nHello"
        )
        parsed = parse_email(EmailInput(raw_eml=raw))
        self.assertEqual(parsed["to"], ["a@example.org"])
        codes = {r["code"] for r in score_email(parsed, POLICY, {})["reasons"]}
        self.assertTrue(
            {"reply_mismatch", "reply_suspicious", "return_mismatch"} <= codes
        )
        self.assertEqual(normalize("example.org。"), "example.org")
        anchors = "".join(f'<a href="https://example.org/{i}">item' for i in range(101))
        parsed = parse_email(
            EmailInput(
                from_addr="a@example.org", body=anchors + '<a href="data:,review">more'
            )
        )
        self.assertEqual(len(parsed["urls"]), 100)
        codes = {r["code"] for r in score_email(parsed, POLICY, {})["reasons"]}
        self.assertTrue({"dangerous_link", "urls_truncated"} <= codes)

    def test_replay_and_summary(self):
        from backend.api_sec.policy import ApiSecPolicy
        from backend.api_sec.store import ApiSecStore

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "api-sec.sqlite"
            store = ApiSecStore(path, ApiSecPolicy())
            import sqlite3
            from contextlib import closing

            with closing(sqlite3.connect(path)) as conn:
                conn.executemany(
                    "insert into api_events(id,ts,actor,method,endpoint,status,synthetic) values(?,?,'A','GET','/',200,1)",
                    [
                        ("old", "2010-01-02T10:00:00Z"),
                        ("future", "9999-01-01T00:00:00Z"),
                    ],
                )
                conn.commit()
            self.assertEqual([r["id"] for r in store.recent_events(limit=1)], ["old"])

    def test_concurrent_recording(self):
        from concurrent.futures import ThreadPoolExecutor

        def record(i):
            event = {
                "actor": "A",
                "id": str(i),
                "ts": "2011-02-02T12:00:00Z",
                "endpoint": "/profile",
                "response_bytes": 30 * 1048576,
            }
            res = self.client.post(
                "/v1/api-sec/analyze", json={"event": event, "record": True}
            )
            self.assertEqual(res.status_code, 200)
            return {r["code"] for r in res.json()["reasons"]}

        with ThreadPoolExecutor(max_workers=4) as pool:
            codes = list(pool.map(record, range(4)))
        self.assertEqual(sum("bulk_egress_volume" in c for c in codes), 1)
        summary = self.client.get("/v1/api-sec/summary").json()
        self.assertEqual(summary["total_alerts"], 4)
        self.assertEqual(summary["by_category"]["exfiltration"], 4)
