import json
from pathlib import Path
import unittest

from score import score


class CorpusTests(unittest.TestCase):
    def test_fixture_and_ground_truth_cover_the_same_independent_cases(self):
        root = Path(__file__).resolve().parent
        cases = json.loads((root / "fixtures/cases.json").read_text())
        key = json.loads((root / "expected-findings/cases.json").read_text())
        self.assertEqual(len(cases), len({case["id"] for case in cases}))
        self.assertEqual({case["id"] for case in cases}, set(key))
        self.assertGreaterEqual(len(cases), 30)
        self.assertGreaterEqual(sum(not case["findings"] for case in key.values()), 5)
        self.assertTrue(all({"id", "before", "after", "contract"} == set(case) for case in cases))

    def test_scores_false_positives_misses_and_incomplete_coverage(self):
        key = {"A": {"findings": [{"id": "one", "severity": "high"}, {"id": "two", "severity": "low"}]},
               "B": {"findings": []}, "C": {"findings": [{"id": "hidden", "severity": "critical"}]}}
        report = {"reviewed": ["A", "B"], "findings": [{"case": "A", "finding": "two"}, {"case": "B", "finding": "wrong"}]}
        result = score(key, report)
        self.assertEqual(result, {"total_cases": 3, "reviewed_cases": 2, "true_positives": 1, "false_positives": 1,
                                  "missed_findings": 1, "missed_high_or_critical": 1, "precision": 0.5, "recall": 0.5})
        report["findings"].append({"case": "C", "finding": "hidden"})
        with self.assertRaises(ValueError):
            score(key, report)
