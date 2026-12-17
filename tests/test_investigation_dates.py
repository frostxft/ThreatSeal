import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient

from backend.importer import build
from backend.main import create_app


class InvestigationDates(unittest.TestCase):
    def test_unflagged_day_empty_day_and_inclusive_range(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "test.sqlite"
            (root / "logon.csv").write_text(
                "id,date,user,pc,activity\n"
                "a,01/01/2010 23:55:00,A,P,Logon\n"
                "b,01/02/2010 00:00:00,A,P,Logoff\n"
                "c,01/02/2010 10:00:00,B,Q,Logon\n"
                "d,01/03/2010 12:00:00,A,P,Logon\n"
            )
            build(root, {"A", "B"}, db)
            with TestClient(create_app(db)) as client:
                day = client.get("/v1/investigate/A?day=2010-01-02")
                self.assertEqual(day.status_code, 200)
                self.assertEqual(day.json()["reasons"], [])
                self.assertEqual(day.json()["events"][-1]["summary"], "Logged off P")
                self.assertEqual(
                    client.get("/v1/investigate/A?day=2010-01-04").status_code, 404
                )
                route = "/v1/investigate/a/events"
                result = client.get(
                    route, params={"from": "2010-01-01", "to": "2010-01-02"}
                )
                self.assertEqual(result.status_code, 200)
                self.assertEqual(
                    [(e["id"], e["summary"]) for e in result.json()["events"]],
                    [("a", "Logged onto P"), ("b", "Logged off P")],
                )
                self.assertEqual(
                    client.get(
                        route, params={"from": "2010-01-04", "to": "2010-01-04"}
                    ).json()["events"],
                    [],
                )
                for end, code in (
                    ("2009-12-31", 422),
                    ("2010-03-01", 200),
                    ("2010-03-02", 422),
                ):
                    self.assertEqual(
                        client.get(
                            route, params={"from": "2010-01-01", "to": end}
                        ).status_code,
                        code,
                    )
