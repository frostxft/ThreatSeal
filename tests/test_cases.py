import json
import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from fastapi.testclient import TestClient

from backend.features import NAMES
from backend.importer import build
from backend.main import create_app


class CaseAPI(unittest.TestCase):
    def test_self_ranking_and_cross_account_evidence(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            path = folder / "snapshot.sqlite"
            (folder / "logon.csv").write_text(
                "id,date,user,pc,activity\na,01/02/2010 00:00:00,A,P,Logon\n"
                "b,01/02/2010 00:01:00,B,Q,Logon\n"
            )
            build(folder, {"A", "B"}, path)
            reason = {
                "key": "switch",
                "stage": "S4",
                "title": "Possible misuse",
                "contribution": 7,
                "explanation": "Observed subsequent email",
                "refs": [["logon", "a"], ["email", "e"]],
            }
            with sqlite3.connect(path) as c:
                c.executescript("""
                    create table scores(actor,day,self_z,score,reasons,stages,hr,model,
                                        window_start,coverage,retrospective,primary key(actor,day));
                    create table daily(actor,day,vals,stats);
                    create table owners(pc,day,actor);
                    insert into employee_names values('A','Alice Example'),('C','Cory Example');
                    insert into users values('A','Analyst','Operations','T',null,'2009-12','2010-01',0);
                    insert into users values('C','Manager','Operations','T',null,'2009-12','2010-01',0);
                    insert into owners values('P','2010-01-01','C');
                """)
                day = "2010-01-02"
                c.executemany(
                    "insert into scores values(?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        (
                            "A",
                            day,
                            10,
                            7,
                            json.dumps([reason]),
                            '["S4"]',
                            0,
                            0.8,
                            day,
                            '["S4"]',
                            7,
                        ),
                        ("B", day, 3, 90, "[]", "[]", 1, 0.9, day, "[]", 135),
                    ),
                )
                c.execute(
                    "insert into daily values(?,?,?,?)",
                    (
                        "A",
                        day,
                        json.dumps([0] * len(NAMES)),
                        json.dumps(
                            {"own": None, "peer": None, "history": 2, "novel": []}
                        ),
                    ),
                )
            with sqlite3.connect(folder / "context.sqlite") as c:
                c.executescript("""
                    create table context(source,id,actor,ts,pc,action,email_to_count);
                    insert into context values('email','e','C','2010-01-02T00:20:00','P','Send',6);
                """)
            with TestClient(create_app(path)) as client:
                self.assertEqual(
                    [r["actor"] for r in client.get("/v1/cases").json()], ["A", "B"]
                )
                self.assertEqual(len(client.get("/v1/cases?stage=S4").json()), 1)
                self.assertEqual(
                    client.get("/v1/cases/a").json()["timeline"][0]["reasons"][0][
                        "refs"
                    ],
                    reason["refs"],
                )
                self.assertEqual(client.get("/v1/cases?stage=S9").status_code, 422)
                params = {"from": day, "to": day}
                chart = client.get("/v1/actors/A/series", params=params).json()
                self.assertIsNone(chart["days"][0]["features"]["usb"]["own"])
                graph = client.get("/v1/graph/A", params=params).json()
                nodes = {node["id"]: node for node in graph["nodes"]}
                self.assertEqual(nodes["actor:C"]["display_name"], "Cory Example")
                self.assertEqual(nodes["pc:P"]["usual_account_name"], "Cory Example")
                self.assertEqual(
                    client.get("/v1/cases?q=Alice").json()[0]["actor"], "A"
                )
                self.assertEqual(
                    client.get(
                        "/v1/graph/A", params={**params, "to": "2010-04-01"}
                    ).status_code,
                    422,
                )
                details = client.get("/v1/investigate/A", params={"day": day}).json()
                self.assertEqual(details["peak_score"], 10)
                self.assertEqual(details["stage_score"], 7)
                narrative = client.get("/v1/cases/A").json()["narrative"]
                self.assertIn("possible misuse", narrative.lower())
                self.assertIn(day, narrative)
                events = details["events"]
                self.assertEqual(
                    [(e["id"], e["actor"]) for e in events], [("a", "A"), ("e", "C")]
                )
                self.assertEqual(events[0]["detail"], "Logon")
                self.assertIn("Cory Example", events[0]["summary"])
                self.assertEqual(events[1]["display_name"], "Cory Example")
