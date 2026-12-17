import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.importer import build
from backend.main import create_app
from backend.phishing.adapter import scan
from backend.phishing.lookalike import compare
from backend.phishing.parse import EmailInput, parse_email
from backend.phishing.router import SAMPLES
from backend.phishing.score import score_email
from backend.policy import POLICY

DIRECTORY = {"FBA0348": {"display_name": "Francis Brian Armstrong", "role": "Manager"}}


def scored(**payload):
    return score_email(parse_email(EmailInput(**payload)), POLICY, DIRECTORY)


class PhishingSignals(unittest.TestCase):
    def test_lookalike_matches(self):
        targets = ("dtaa.com", "office.com", "microsoft.com")
        for host, technique in (
            ("dtba.com", "edit_distance"),
            ("micros0ft.com", "confusable"),
            ("dtaa.com.fixture.invalid", "brand_embedding"),
            ("dtaa-support.com", "brand_embedding"),
            ("dtаа.com".encode("idna").decode(), "confusable"),
        ):
            with self.subTest(host=host):
                self.assertIn(
                    technique, {m["technique"] for m in compare(host, targets)}
                )
        self.assertEqual(compare("mail.dtaa.com", targets), [])
        self.assertEqual(compare("news.example.org", targets), [])

    def test_rfc822_and_html_link(self):
        message = """From: DTAA IT Support <fixture@sender.invalid>
To: Person <a@example.invalid>
Cc: Colleague <b@example.invalid>
Reply-To: alternate@gmail.com
Authentication-Results: fixture.invalid; spf=softfail; dkim=pass
Content-Type: text/html; charset=UTF-8
Subject: Fixture

<a href="https://example.invalid/path">https://dtaa.com</a>
https://[::1]/
"""
        result = scored(raw_eml=message)
        self.assertEqual(
            result["headers"]["auth"],
            {"spf": "softfail", "dkim": "pass", "dmarc": "not_present"},
        )
        self.assertEqual(
            result["recipients_preview"], ["a@example.invalid", "b@example.invalid"]
        )
        self.assertEqual(result["auth_status"], "header_claims_unverified")
        self.assertTrue(
            {"masked_link", "literal_link", "reply_mismatch", "spf_fail"}
            <= {r["code"] for r in result["reasons"]}
        )
        self.assertEqual(
            scored(raw_eml="From: staff@dtaa.com\n\nNotes")["auth_status"],
            "not_present",
        )
        self.assertIn(
            "vip_external",
            {
                r["code"]
                for r in scored(
                    from_addr="staff@fixture.invalid",
                    display_name="Francis Brian Armstrong",
                )["reasons"]
            },
        )

    def test_fixture_regression(self):
        values = {"malicious": [], "benign": []}
        for sample in SAMPLES:
            self.assertTrue(sample["synthetic"])
            with self.subTest(sample=sample["id"]):
                result = scored(
                    **(sample.get("payload") or {"raw_eml": sample["raw_eml"]})
                )
                self.assertEqual(result["verdict"], sample["expected_verdict"])
                values[sample["label"]].append(result["score"])
        self.assertGreater(min(values["malicious"]), max(values["benign"]))


    def test_m365_credential_expiry_phish_scores_high(self):
        raw = (
            "From: Microsoft 365 Support <admin@m365-security-check.example>\n"
            "Subject: Action Required: Your password expires in 24 hours\n\n"
            "Dear user,\n"
            "Your account password is set to expire within 24 hours. To avoid losing "
            "access to email and files, confirm your current credentials below:\n"
            "[Keep Current Password] -> http://login-verify.example\n"
        )
        result = scored(raw_eml=raw)
        self.assertEqual(result["verdict"], "high")
        self.assertGreaterEqual(result["score"], 65)
        codes = {r["code"] for r in result["reasons"]}
        self.assertTrue(
            {"brand_external", "urgency", "credentials", "suspicious_link"}.issubset(
                codes
            )
        )


class PhishingAPI(unittest.TestCase):
    def test_api_and_policy_gate(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "absent.sqlite"
            with TestClient(create_app(path)) as client:
                samples = client.get("/v1/email/samples").json()
                self.assertEqual(len(samples), 18)
                flags = client.get(
                    "/v1/email/flags?source=synthetic&min_score=65"
                ).json()
                self.assertTrue(
                    flags and all(f["synthetic"] and f["score"] >= 65 for f in flags)
                )
                self.assertEqual(client.get("/v1/email/flags?source=cert").json(), [])
                self.assertEqual(client.get("/v1/email/unknown").status_code, 404)
                self.assertEqual(
                    client.get("/v1/email/ceo").json()["verdict"], "medium"
                )
                profile = client.get("/v1/email/sender/fixture@dtaa.co").json()
                self.assertEqual(profile["lookup_basis"], "address_not_stored_in_cert")
                self.assertTrue(profile["lookalikes"])
                live = client.post(
                    "/v1/email/analyze", json={"raw_eml": samples[0]["raw_eml"]}
                )
                self.assertEqual(live.status_code, 200)
                self.assertEqual(live.json()["source"], "live")
                self.assertEqual(
                    client.post(
                        "/v1/email/analyze", json={"from_addr": "user@dtaa.com"}
                    ).json()["verdict"],
                    "low",
                )
                self.assertEqual(
                    client.post(
                        "/v1/email/analyze", json={"raw_eml": "garbage"}
                    ).status_code,
                    422,
                )
                self.assertEqual(
                    client.post(
                        "/v1/email/analyze", content=b"x" * 1_100_001
                    ).status_code,
                    413,
                )
                self.assertFalse(path.exists())
            off = POLICY.model_copy(
                update={
                    "phishing": POLICY.phishing.model_copy(update={"enabled": False})
                }
            )
            with (
                patch("backend.main.POLICY", off),
                TestClient(create_app(path)) as client,
            ):
                self.assertNotIn(
                    "/v1/email/flags", client.get("/openapi.json").json()["paths"]
                )

    def test_cert_first_external_uses_earlier_email_and_never_claims_auth(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "test.sqlite"
            (root / "email.csv").write_text(
                "id,date,user,pc,to,cc,bcc,from,size,attachments,content\n"
                "a,01/01/2010 09:00:00,A,P,b@vendor.invalid,,,a@dtaa.com,123,0,\n"
                "b,01/02/2010 21:00:00,A,P,b@vendor.invalid,,,a@dtaa.com,123,1,\n"
                "c,01/03/2010 21:00:00,A,P,c@other.invalid,,,a@dtaa.com,123,1,\n"
            )
            build(root, {"A"}, path)
            with sqlite3.connect(path) as conn:
                conn.row_factory = sqlite3.Row
                flags = scan(conn, POLICY, {})
            self.assertEqual([f["id"] for f in flags], ["c"])
            self.assertEqual(flags[0]["auth_status"], "not_present_in_source")
            self.assertIsNone(flags[0]["subject"])
            with TestClient(create_app(path)) as client:
                profile = client.get("/v1/email/sender/A").json()
                self.assertEqual(profile["total_events_in_db"], 3)
                self.assertEqual(profile["flagged_count"], 1)

    def test_cert_context_masquerade_uses_cp1_reference(self):
        import json

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "test.sqlite"
            (root / "logon.csv").write_text(
                "id,date,user,pc,activity\nl,01/01/2010 20:00:00,A,P,Logon\n"
            )
            build(root, {"A"}, path)
            with sqlite3.connect(root / "context.sqlite") as context:
                context.executescript("""
                    create table context(source,id,actor,ts,pc,action,email_to_count,primary key(source,id));
                    insert into context values('email','e','B','2010-01-01T20:45:00','P','Send',6);
                """)
            with sqlite3.connect(path) as conn:
                conn.row_factory = sqlite3.Row
                conn.execute("attach ? as aux", (str(root / "context.sqlite"),))
                conn.execute("create table scores(actor,day,reasons)")
                conn.execute(
                    "insert into scores values(?,?,?)",
                    (
                        "A",
                        "2010-01-01",
                        json.dumps(
                            [
                                {
                                    "key": "switch",
                                    "refs": [["email", "e"], ["logon", "l"]],
                                }
                            ]
                        ),
                    ),
                )
                flags = scan(conn, POLICY, {})
            self.assertEqual(len(flags), 1)
            flag = flags[0]
            self.assertEqual(
                (flag["target_actor"], flag["suspected_actor"]), ("B", "A")
            )
            self.assertEqual(flag["recipient_count"], 6)
            self.assertEqual(flag["auth_status"], "not_present_in_source")
            self.assertIn(("logon", "l"), flag["reasons"][0]["evidence"]["refs"])


class PhishingHardening(unittest.TestCase):
    def test_multiple_froms_and_short_brand(self):
        result = scored(
            raw_eml="From: real@dtaa.com\nFrom: Francis Brian Armstrong <test@hp-support.com>\n\nFixture"
        )
        by_code = {reason["code"]: reason for reason in result["reasons"]}
        self.assertTrue(
            {"multiple_from", "sender_lookalike", "vip_external"} <= by_code.keys()
        )
        self.assertEqual(len(result["headers"]["all_from_addrs"]), 2)
        self.assertEqual(result["lookalikes"][0]["target"], "hp.com")
        self.assertEqual(
            compare("hp-support.com", ["hp.com"])[0]["technique"], "brand_embedding"
        )

    def test_dangerous_schemes_keep_evidence_inert(self):
        for scheme in ("javascript", "data", "vbscript"):
            with self.subTest(scheme=scheme):
                result = scored(
                    from_addr="real@dtaa.com",
                    body=f'<a href="{scheme}:local-fixture">https://dtaa.com</a>',
                )
                self.assertIn("dangerous_link", {r["code"] for r in result["reasons"]})
                self.assertEqual(result["urls"][0]["url"], scheme + ":")

    def test_offline_vip_parity(self):
        with (
            TemporaryDirectory() as tmp,
            TestClient(create_app(Path(tmp) / "missing.sqlite")) as client,
        ):
            sample = next(sample for sample in SAMPLES if sample["id"] == "ceo")
            analyzed = client.post(
                "/v1/email/analyze", json={"raw_eml": sample["raw_eml"]}
            ).json()
            demo = client.get("/v1/email/ceo").json()
            self.assertEqual(analyzed["score"], demo["score"])
            self.assertEqual(analyzed["reasons"], demo["reasons"])
            self.assertIn(
                "vip_external", {reason["code"] for reason in analyzed["reasons"]}
            )

    def test_queue_dedupes_after_filtering_before_limit(self):
        from backend.phishing.score import inspection

        def alert(id, points):
            return inspection(
                POLICY.phishing,
                {
                    "f": {
                        "code": "f",
                        "category": "behavioral",
                        "explanation": "Same signal",
                        "points": points,
                    }
                },
                id=id,
                source="cert",
                synthetic=False,
                ts="2010-01-01T12:00:00",
                sender="A",
                workstation="P",
                display_name=None,
                recipients_preview=[],
                subject=None,
                auth_status="not_present_in_source",
            )

        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.sqlite"
            sqlite3.connect(path).close()
            # Keep startup fixture small while exercising the real router without importing data.
            from fastapi import FastAPI

            from backend.phishing.router import make_router

            def connect():
                return sqlite3.connect(path)

            router, _ = make_router(path, connect, POLICY)
            app = FastAPI()
            app.include_router(router)
            with (
                patch(
                    "backend.phishing.adapter.scan",
                    return_value=[alert("low", 36), alert("high", 60)],
                ),
                TestClient(app) as client,
            ):
                result = client.get("/v1/email/flags?source=cert&limit=1").json()
                self.assertEqual(
                    [(f["id"], f["duplicate_count"]) for f in result], [("high", 2)]
                )
                ungrouped = client.get(
                    "/v1/email/flags?source=cert&dedupe=false"
                ).json()
                self.assertEqual(
                    [(f["id"], f["duplicate_count"]) for f in ungrouped],
                    [("high", 1), ("low", 1)],
                )
