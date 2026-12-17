import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient

from backend.importer import build
from backend.main import create_app


class Detection(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "test.sqlite"
        (
            self.root / "email.csv"
        ).write_text("""id,date,user,pc,to,cc,bcc,from,size,attachments,content
a,01/02/2010 00:06:00,A,P,to@dtaa.com,,bcc@other.org,a@dtaa.com,200,1,PRIVATE
a,01/02/2010 00:06:00,A,P,to@dtaa.com,,bcc@other.org,a@dtaa.com,200,1,PRIVATE
b,01/02/2010 00:06:00,B,P,to@dtaa.com,,,b@dtaa.com,999999,4,PRIVATE
c,01/02/2010 00:07:00,B,P,to@other.org,,,b@dtaa.com,999999,0,PRIVATE
d,invalid,A,P,to@other.org,,,a@dtaa.com,200,1,PRIVATE
""")
        (self.root / "device.csv").write_text("""id,date,user,pc,activity
e,01/01/2010 23:55:00,A,P,Connect
f,01/01/2010 23:55:00,B,P,Connect
g,01/01/2010 23:57:00,B,P,Disconnect
""")
        (self.root / "file.csv").write_text("""id,date,user,pc,filename
h,01/02/2010 00:05:00,A,P,test.doc
i,01/02/2010 00:05:00,B,P,test.doc
j,01/01/2010 23:56:00,B,Q,test.doc
""")
        (self.root / "http.csv").write_text("""id,date,user,pc,url
k,01/02/2010 00:05:00,B,P,https://other.org/?PRIVATE
""")

    def test_evidence(self):
        for _ in range(2):
            build(self.root, {"A", "B"}, self.db)
            with TestClient(create_app(self.db)) as client:
                summary = client.get("/v1/summary").json()
                self.assertEqual(summary["events"], 10)
                self.assertEqual(summary["rejected"]["email"], 1)
                self.assertEqual(
                    [
                        (r["actor"], r["score"])
                        for r in client.get("/v1/suspects").json()
                    ],
                    [("A", 100)],
                )
                case = client.get("/v1/investigate/A?day=2010-01-02").json()
                self.assertEqual([e["id"] for e in case["events"]], ["e", "h", "a"])
                self.assertNotIn("PRIVATE", str(case))
                unflagged = client.get("/v1/investigate/B?day=2010-01-02")
                self.assertEqual(unflagged.status_code, 200)
                self.assertEqual(unflagged.json()["reasons"], [])
                self.assertEqual(
                    client.get("/v1/investigate/B?day=2010-01-03").status_code, 404
                )

    def test_conflicting_input(self):
        import sqlite3

        with (self.root / "file.csv").open("a") as f:
            f.write("h,01/02/2010 00:05:00,A,P,changed.doc\n")
        with self.assertRaises(sqlite3.IntegrityError):
            build(self.root, {"A"}, self.db)
        self.assertFalse(self.db.exists())

    def test_export_integrity(self):
        import hashlib

        build(self.root, {"A"}, self.db)
        with TestClient(create_app(self.db)) as client:
            url = "/v1/investigate/A/export?day=2010-01-02"
            result = client.get(url)
            digest = result.headers["X-Checksum-SHA256"]
            self.assertEqual(result.headers["X-Prev-Checksum-SHA256"], "genesis")
            first = result.json()
            self.assertIsNone(first.pop("prev_export_sha256"))
            second_resp = client.get(url)
            self.assertEqual(second_resp.headers["X-Prev-Checksum-SHA256"], digest)
            second = second_resp.json()
            self.assertEqual(second.pop("prev_export_sha256"), digest)
            self.assertEqual(first, second)
            self.assertEqual(hashlib.sha256(result.content).hexdigest(), digest)
            self.assertNotEqual(
                hashlib.sha256(result.content + b" ").hexdigest(), digest
            )
            self.assertNotIn(b"PRIVATE", result.content)
