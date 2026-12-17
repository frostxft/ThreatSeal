import unittest

from backend.scoring import coverage, rolling


class Campaign(unittest.TestCase):
    def test_window_and_signature(self):
        self.assertGreater(coverage({"S0", "S3"}), coverage({"S0", "S2"}))
        rows = [(1, 10, ["S1"], False), (60, 10, ["S3"], True), (61, 5, [], False)]
        windows = list(rolling(rows))
        self.assertEqual(windows[1][0], round(20 * coverage({"S1", "S3"}) * 1.5, 5))
        self.assertEqual(windows[2], (15, 60, ["S3"]))
