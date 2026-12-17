import unittest

from backend.baseline import calculate


class Baseline(unittest.TestCase):
    def test_causal_and_cold(self):
        def run(future):
            rows = [
                {"actor": a, "role": "R", "day": f"2010-01-{i:02}", "values": [v]}
                for i in range(1, 13)
                for a, v in [("A", 0 if i < 11 else 5 if i == 11 else future), ("B", 2)]
            ]
            return list(calculate(rows))

        a = run(999)
        self.assertEqual(a[:-2], run(0)[:-2])
        self.assertIsNone(a[0]["own"])
        self.assertIsNone(a[1]["peer"])
        self.assertEqual(a[2]["peer"][0], [1])
        self.assertEqual(a[20]["own"][2], [5])
        self.assertEqual(a[20]["novel"], [0])
        self.assertEqual(a[20]["peer"][0], [1])

    def test_other_account_session(self):
        import sqlite3

        from backend.features import switches

        with sqlite3.connect(":memory:") as c:
            c.execute("attach ':memory:' as aux")
            c.execute(
                "create table events(source,id,actor,ts,pc,action,email_to_count)"
            )
            c.execute("create table aux.context as select * from events")
            c.execute(
                "insert into aux.context values('email','e','B','2010-01-02T00:10:00','P','Send',6)"
            )
            args = ("A", "P", "2010-01-01T23:50:00", "B")
            self.assertIsNone(switches(c, *args))
            c.execute(
                "insert into aux.context values('logon','b','B','2010-01-02T00:05:00','P','Logon',null)"
            )
            self.assertEqual(
                switches(c, *args)[:3],
                ("2010-01-02T00:10:00", ["logon", "b"], ["email", "e"]),
            )
