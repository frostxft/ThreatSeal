import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.api_sec.analyzer import analyze_event, parse_raw_http
from backend.api_sec.generator import generate_scenario
from backend.api_sec.internal_threats import scan
from backend.api_sec.models import ApiEvent
from backend.api_sec.store import _SCHEMA, ApiSecStore
from backend.directory import load_directory
from backend.features import NAMES
from backend.main import create_app
from backend.phishing.adapter import scan as lookup
from backend.policy import POLICY

MB = 1048576
NOW = "2026-01-01T12:00:00Z"


def codes(alert):
    return {r["code"] for r in alert["reasons"]}


def employees(c):
    c.row_factory = sqlite3.Row
    c.executescript("""
    create table users(actor,role,department,team,supervisor,first_month,last_seen_month,leaver);
    insert into users values ('A','Engineer','Design','QA','B','2010-01','2011-05',0),
    ('B','Manager','Design','QA',null,'2010-01','2011-05',0),
    ('C','ITAdmin','Support','QA','B','2010-01','2010-12',1);
    create table employee_names(actor,display_name);
    insert into employee_names values ('A','Alice M Example'),('B','Bob N Example'),('C','Chris P Example');
    create table owners(actor,pc);
    insert into owners values ('A','PC1'),('A','PC1'),('A','X'),('B','X'),('C','X'),('C','PC3');
    """)
    return load_directory(c, {"A": {"score": 5, "peak_day": "2011-01-01"}})


class DirectoryTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.app = create_app(Path(temp.name) / "missing.sqlite")
        self.client = TestClient(self.app).__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        with closing(sqlite3.connect(":memory:")) as c:
            self.app.state.profiles, self.shared = employees(c)

    def test_dashboard_revalidates_entry_and_shared_modules(self):
        page = self.client.get("/?desk=1&view=email")
        self.assertIn('src="/desk-assets/directory.js"', page.text)
        self.assertEqual(page.headers["cache-control"], "no-cache")
        for name in ("directory.js", "api.js", "admin-session.js", "style.css"):
            url = "/desk-assets/" + name
            asset = self.client.get(url)
            self.assertEqual(asset.status_code, 200)
            self.assertEqual(asset.headers["cache-control"], "no-cache")
            cached = self.client.get(
                url, headers={"If-None-Match": asset.headers["etag"]}
            )
            self.assertEqual(cached.status_code, 304)
            self.assertEqual(cached.headers["cache-control"], "no-cache")

    def gate(self, actor="A", path="workspace/profile", **kw):
        res = self.client.post(
            "/v1/authorize",
            json=dict(actor=actor, endpoint="/api/v1/" + path, record=False, **kw),
        )
        self.assertEqual(res.status_code, 200, res.text[:250])
        return res.json()

    def test_quarantine_attribution_and_history(self):
        url = "/v1/api-sec/quarantine/A"
        self.assertEqual(self.client.get(url).json()["history"], [])
        response = self.client.post(
            url,
            headers={"X-Admin-Actor": "b"},
            json={"reason": "Review", "admin_actor": "C"},
        )
        self.assertEqual(response.status_code, 200)
        current = response.json()
        self.assertEqual(
            (
                current["quarantined_by"],
                current["quarantined_by_name"],
                current["quarantined_by_role"],
            ),
            ("B", "Bob N Example", "Manager"),
        )
        self.assertEqual(self.client.get(url).json()["current"], current)
        self.assertEqual(self.client.get("/v1/api-sec/quarantine").json(), [current])
        self.assertTrue(
            self.client.delete(url, headers={"X-Admin-Actor": "C"}).json()["released"]
        )
        data = self.client.get(url).json()
        self.assertFalse(data["active"])
        self.assertIsNone(data["current"])
        release, cut = data["history"]
        self.assertEqual(
            (release["action"], release["admin_actor"], release["admin_role"]),
            ("release", "C", "ITAdmin"),
        )
        self.assertEqual(
            (cut["action"], cut["admin_name"], cut["reason"]),
            ("quarantine", "Bob N Example", "Review"),
        )
        self.assertGreater(release["id"], cut["id"])

    def test_admin_body_and_legacy_default(self):
        url = "/v1/api-sec/quarantine/A"
        self.assertEqual(
            self.client.post(url, json={"admin_actor": "B"}).json()["quarantined_by"],
            "B",
        )
        self.client.delete(url)
        self.assertEqual(
            self.client.get(url).json()["history"][0]["admin_actor"], "analyst"
        )
        self.assertEqual(self.client.post(url).json()["quarantined_by"], "analyst")

    def test_http_exchange(self):
        for path, status in [
            ("users/A/profile", "200 OK"),
            ("admin/export", "403 Forbidden"),
        ]:
            data = self.gate(path=path, pc="PC1", mfa_verified=False)
            raw = data["raw_http_request"]
            self.assertTrue(raw.startswith(f"GET /api/v1/{path} HTTP/1.1\r\n"))
            self.assertIn("X-PC: PC1", raw)
            self.assertIn("X-MFA-Verified: false", raw)
            self.assertNotIn("X-Status", raw)
            headers, body = data["raw_http_response"].split("\r\n\r\n")
            self.assertTrue(headers.startswith("HTTP/1.1 " + status))
            self.assertIn("Content-Type: application/json", headers)
            self.assertIn(f"Content-Length: {len(body.encode())}", headers)
            self.assertEqual(json.loads(body)["allowed"], status == "200 OK")

    def test_directory_and_quarantine(self):
        self.assertEqual(self.shared, {"X"})
        result = self.client.get(
            "/v1/directory?q=alice&role=Engineer&status=active"
        ).json()
        self.assertEqual(result["summary"]["privileged"], 2)
        (u,) = result["users"]
        self.assertEqual(
            (u["usual_pc"], u["supervisor_name"], u["peak_score"]),
            ("PC1", "Bob N Example", 5),
        )
        self.assertTrue(u["linked_case_url"])
        url = "/v1/api-sec/quarantine/A"
        self.client.post(url)
        self.assertEqual(
            self.client.get("/v1/directory/A").json()["status"], "quarantined"
        )
        self.assertFalse(self.gate()["allowed"])
        self.client.delete(url)
        self.assertTrue(self.gate()["allowed"])
        self.app.state.profiles = {}
        self.assertEqual(self.client.get("/v1/directory").json()["users"], [])
        self.assertEqual(self.client.get("/v1/directory/A").status_code, 404)
        self.assertEqual(self.client.get("/v1/api-sec/internal-threats").json(), [])

    def test_role_lifecycle_and_support(self):
        for path in ["admin/export", "hr/salaries/205"]:
            self.assertIn(
                "ad_role_violation", codes(self.gate(path=path, object_owner="B"))
            )
        self.assertTrue(self.gate("C")["allowed"])
        strict = self.gate("C", strict_ad_lifecycle=True)
        self.assertFalse(strict["allowed"])
        self.assertIn("ad_departed_account", codes(strict))
        self.assertFalse(self.gate(pc="PC3")["allowed"])
        with patch("backend.api_sec.router.utc_now_iso", return_value=NOW):
            support = self.gate("C", pc="PC1")
            self.assertTrue(support["allowed"])
            self.assertEqual(support["score"], 20)
        with patch(
            "backend.api_sec.router.utc_now_iso", return_value=NOW.replace("12:", "22:")
        ):
            self.assertFalse(self.gate("C", pc="PC1")["allowed"])

    def test_approval_integrity_and_cap(self):
        self.assertTrue(self.gate(response_bytes=25 * MB)["allowed"])
        self.assertIn("role_download_cap", codes(self.gate(response_bytes=25 * MB + 1)))
        for other in [None, "A", "C", "unknown"]:
            denial = self.gate(path="transfer", second_approver=other)
            self.assertFalse(denial["allowed"])
            self.assertIn("dual_approval_missing", codes(denial))
        self.assertTrue(self.gate(path="treasury", second_approver="B")["allowed"])
        self.assertTrue(
            self.gate(payload_sha256="a" * 64, expected_payload_sha256="A" * 64)[
                "allowed"
            ]
        )
        self.assertFalse(
            self.gate(payload_sha256="a" * 64, expected_payload_sha256="b" * 64)[
                "allowed"
            ]
        )

    def test_sender_identity_and_wallet(self):
        # Supply an authoritative directory independently of CERT event storage.
        from backend.phishing.parse import EmailInput, parse_email
        from backend.phishing.score import score_email

        def inspect(address, **kw):
            return score_email(
                parse_email(EmailInput(from_addr=address, **kw)),
                POLICY,
                self.app.state.profiles,
            )

        for address, status in [
            ("alice.m.example@dtaa.com", "verified_member"),
            ("staff@dtaa.com", "service_mailbox"),
            ("x@dtaa.com", "not_in_directory"),
            ("chris.p.example@dtaa.com", "departed_member"),
        ]:
            self.assertEqual(inspect(address)["ad_status"], status)
        self.assertIn("ad_unknown_internal_sender", codes(inspect("x@dtaa.com")))
        self.assertIn("ad_departed_sender", codes(inspect("chris.p.example@dtaa.com")))
        self.assertIn(
            "ad_sender_mismatch",
            codes(inspect("x@example.org", display_name="Alice M Example")),
        )
        for wallet in ["bc1" + "q" * 35, "1" + "A" * 29, "0x" + "a" * 40]:
            self.assertIn(
                "crypto_wallet_lure",
                codes(inspect("x@example.org", body="decrypt " + wallet)),
            )
            self.assertNotIn(
                "crypto_wallet_lure", codes(inspect("x@example.org", body=wallet))
            )


class EventTests(unittest.TestCase):
    def test_store_upgrade(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "old.sqlite"
            with closing(sqlite3.connect(path)) as c:
                c.executescript(_SCHEMA)
                c.execute(
                    "insert into api_events(id,ts,actor,method,endpoint,status,synthetic) values('x',?,'A','GET','/',200,1)",
                    (NOW,),
                )
                c.commit()
            for _ in range(2):
                store = ApiSecStore(path, POLICY.api_sec)
                self.assertIsNone(store.recent_events()[0]["pc"])
            e = ApiEvent(
                ts=NOW,
                actor="A",
                endpoint="/",
                response_bytes=10,
                mfa_verified=False,
                pc="PC1",
                payload_sha256="a" * 64,
            )
            store.record(e, self.analyze(e))
            self.assertEqual(len(store.volume_history(e)), 2)
            self.assertIn(False, [r["mfa_verified"] for r in store.recent_events()])

    def analyze(self, event, history=()):
        return analyze_event(event, list(history), POLICY.api_sec, {}, {})

    def test_causal_bytes_and_over_query(self):
        e = ApiEvent(
            ts=NOW,
            actor="A",
            endpoint="/api/v1/export",
            response_bytes=40 * MB,
            object_id="last",
        )
        old = {
            "ts": "2026-01-01T11:45:00Z",
            "actor": "A",
            "status": 200,
            "response_bytes": 60 * MB,
        }
        self.assertIn("bulk_egress_volume", codes(self.analyze(e, [old])))
        for override in [
            {"actor": "B"},
            {"ts": "2026-01-01T11:44:59Z"},
            {"ts": "2026-01-01T12:00:01Z"},
            {"status": 403, "scenario": "sidecar_authorize"},
        ]:
            self.assertNotIn(
                "bulk_egress_volume", codes(self.analyze(e, [old | override]))
            )
        history = [
            {"ts": NOW, "actor": "A", "status": 200, "object_id": str(i)}
            for i in range(7)
        ]
        self.assertIn("authorized_over_query", codes(self.analyze(e, history)))
        history[-1]["status"] = 403
        self.assertNotIn(
            "authorized_over_query", codes(self.analyze(e, history + history))
        )

    def test_raw_and_generators(self):
        raw = parse_raw_http(
            "GET /backup HTTP/1.1\nX-PC: PC1\nContent-Length: 31457280\nX-MFA-Verified: false\nX-Payload-SHA256: "
            + "a" * 64
        )
        self.assertEqual(
            (raw.pc, raw.mfa_verified, raw.response_bytes, raw.payload_sha256),
            ("PC1", False, 30 * MB, "a" * 64),
        )
        self.assertTrue(
            {"bulk_export_after_hours", "large_file_download", "no_mfa_bulk_export"}
            <= codes(
                self.analyze(raw.model_copy(update={"ts": NOW.replace("12:", "23:")}))
            )
        )
        for scenario in ["large_download_exposure", "snowflake_no_mfa_export"]:
            events = generate_scenario(scenario, base_ts=NOW)
            self.assertEqual(self.analyze(events[-1], events[:-1])["verdict"], "high")

    def test_internal_and_unflagged_context(self):
        with closing(sqlite3.connect(":memory:")) as c:
            profiles, shared = employees(c)
            c.executescript("""
            create table scores(actor,day,stages,reasons);
            insert into scores values ('C','2011-01-02','["S2"]','[]');
            create table events(actor,ts,source,id,pc,action,file_ext,file_header_type,email_to_count,recipient_domains);
            insert into events values ('C','2011-01-02T10:00:00','logon','1','PC1','Logon',null,null,null,null),
            ('A','2011-01-02T10:08:00','logon','2','PC1','Logon',null,null,null,null),
            ('C','2011-02-02T10:00:00','logon','3','X','Logon',null,null,null,null),
            ('A','2011-02-02T10:08:00','logon','4','X','Logon',null,null,null,null);
            create table daily(actor,day,vals);
            attach ':memory:' as aux;
            create table aux.context as select * from events where 0;
            insert into aux.context values ('B','2011-01-01T12:00:00','email','mail','X',null,null,null,1,'dtaa.com');
            """)
            for i in range(1, 5):
                c.execute(
                    "insert into daily values ('A',?,?)",
                    (
                        f"2011-01-0{i}",
                        json.dumps([3 if name == "files" else 0 for name in NAMES]),
                    ),
                )
            rows = scan(c, profiles, shared)
            self.assertCountEqual(
                [r["kind"] for r in rows],
                [
                    "offboarding_window",
                    "ghost_account",
                    "pc_handoff",
                    "low_and_slow_drip",
                ],
            )
            self.assertEqual(
                next(r["severity"] for r in rows if r["kind"] == "pc_handoff"), "low"
            )
            result = lookup(c, POLICY, profiles, "mail")
            self.assertEqual(
                (result["score"], result["auth_status"], result["body_preview"]),
                (0, "not_present_in_source", None),
            )
            self.assertIsNone(lookup(c, POLICY, profiles, "missing"))
