import unittest
from unittest.mock import patch

import numpy as np

from backend.benchmark import evaluate


class Chronology(unittest.TestCase):
    def test_no_future_days_or_labels_in_selection(self):
        users = np.tile(["A", "B"], 10)
        days = np.repeat([f"2010-01-{day:02}" for day in range(1, 11)], 2)
        rules = np.tile([80, 0], 10)
        features = np.ones((20, 6))
        answers = [
            {"user": "A", "start": "01/07/2010 01:00:00", "end": "01/08/2010 12:00:00"},
            {"user": "B", "start": "01/09/2010 01:00:00", "end": "01/10/2010 12:00:00"},
        ]
        with patch(
            "backend.benchmark.models",
            return_value=({"forest": np.tile([0, 90], 10)}, "ok"),
        ) as model:
            report = evaluate(users, days, rules, features, answers)
        self.assertEqual(model.call_args.args[1].tolist(), [True] * 12 + [False] * 8)
        self.assertEqual(report["selected"], "rules")
        self.assertEqual(report["validation"]["rules"]["hits"], 1)
        self.assertEqual(report["test"]["rules"]["hits"], 0)
        self.assertEqual(report["test"]["forest"]["hits"], 1)
