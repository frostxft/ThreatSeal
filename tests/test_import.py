import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.metadata import directory, metadata


class Metadata(unittest.TestCase):
    def test_leaver(self):
        with TemporaryDirectory() as tmp, sqlite3.connect(":memory:") as c:
            root = Path(tmp)
            (root / "LDAP").mkdir()
            header = "employee_name,user_id,role,department,team,supervisor\n"
            for month in range(1, 4):
                (root / "LDAP" / f"2010-0{month}.csv").write_text(
                    header
                    + "Manager,B,Lead,D,T,\n"
                    + ("Owner,A,Staff,D,T,Manager\n" if month == 1 else "")
                    + ("Gap,C,Staff,D,T,Manager\n" if month != 2 else "")
                )
            directory(c, root, {})
            self.assertEqual(
                c.execute(
                    "select supervisor,last_seen_month,leaver from users where actor='A'"
                ).fetchone(),
                ("B", "2010-01", 1),
            )
            self.assertEqual(
                c.execute("select sum(leaver) from users").fetchone()[0], 1
            )

    def test_domains(self):
        row = {
            "from": "Alex.Smith@dtaa.com",
            "to": "alex.smith@example.com",
            "cc": "x@us.boeing.com",
            "bcc": "",
            "size": "2",
            "attachments": "1",
        }
        self.assertEqual(
            metadata("email", row)[6:10], (2, "example.com,us.boeing.com", 1, 1)
        )
        row.update(to="alex.smith@dtaa.com", cc="x@notboeing.com")
        self.assertEqual(metadata("email", row)[8:10], (0, 0))

    def test_derived(self):
        self.assertEqual(
            metadata("file", {"filename": "abc.doc", "content": "4D-5A private"})[5],
            "exe",
        )
        self.assertEqual(
            metadata(
                "http",
                {"url": "https://example.org/keylogger/", "content": "salary private"},
            )[3],
            "hacking,job",
        )
