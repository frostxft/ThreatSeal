import unittest
from unittest.mock import patch

from backend.benchmark import evaluate, target


class Chronology(unittest.TestCase):
    def test_exact_dates(self):
        events = [
            ("A", "3", "B", "2010-01-01", ("email", "x")),
            ("A", "3", "A", "2010-01-04", ("logon", "x")),
        ]
        days, actors, refs, _ = target(events, "2010-01-01", "2010-01-05")
        self.assertEqual(days, {("B", "2010-01-01"), ("A", "2010-01-04")})
        self.assertEqual(actors, {"A": "3"})
        self.assertEqual(len(refs), 2)

    def test_selection(self):
        data = [{"day": f"2010-01-{i:02}", "actor": "A"} for i in range(1, 11)]

        def measure(rows, kind, targets, threshold):
            winner = "campaign" if "A" in targets[1] else "hybrid"
            return {"P10": int(kind == winner), "AP": 0}

        validation = [("A", "1", "A", "2010-01-07", ("logon", "v"))]
        with (
            patch("backend.benchmark.rank", return_value=([1], [])),
            patch("backend.benchmark.measure", side_effect=measure),
        ):
            first = evaluate(data, validation)
            second = evaluate(
                data, validation + [("A", "1", "A", "2010-01-10", ("logon", "t"))]
            )
        self.assertEqual(first["selected"], "campaign")
        self.assertEqual(first["selected"], second["selected"])
        self.assertNotEqual(first["test"]["campaign"], second["test"]["campaign"])
