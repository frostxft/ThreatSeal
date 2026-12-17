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
