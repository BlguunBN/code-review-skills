from copy import deepcopy
from typing import Any
import unittest

from v5_labels import classify


TRUTH = {"root": "r", "path": "a.ts", "line": 8, "severity": "high", "cross_file": True}


def judgment(operator_id: str, root: str | None = "r", acceptance: bool | None = True) -> dict:
    return {"operator_id": operator_id, "root": root, "acceptance": acceptance}


def finding(
    occurrence: str, *, root: str | None = "r", acceptance: bool | None = True,
    claims: dict | None = None,
) -> dict:
    return {
        "kind": "finding",
        "id": occurrence,
        "reviewer": {"text": "private reviewer prose", "claims": {**TRUTH, **(claims or {})}},
        "operator_label": {"disputed": False, "judgments": [judgment("op-a", root, acceptance)]},
    }


class LabelsTests(unittest.TestCase):
    def test_plan_example_counts_duplicate_occurrences_once_for_precision(self):
        decisions = [finding("000000c1"), finding("000000c2")]
        original = deepcopy(decisions)
        truth = TRUTH.copy()
        metrics = classify(truth, decisions)
        self.assertEqual((metrics["tp"], metrics["duplicates"], metrics["localized"]), (1, 1, 1))
        self.assertEqual(metrics["distinct_root_precision"], 1.0)
        self.assertEqual(classify(None, [decisions[0]])["fp"], 1)
        self.assertEqual(decisions, original)
        self.assertEqual(truth, TRUTH)
        self.assertNotIn("private reviewer prose", repr(metrics))

    def test_localization_requires_exact_path_and_line(self):
        for claims in ({"path": "b.ts"}, {"line": 9}, {"path": None, "line": None}):
            with self.subTest(claims=claims):
                metrics = classify(TRUTH, [finding("000000c1", claims=claims)])
                self.assertEqual((metrics["tp"], metrics["localized"]), (1, 0))
        metrics = classify(TRUTH, [finding("000000c1", claims={"path": "b.ts"}), finding("000000c2")])
        self.assertEqual((metrics["tp"], metrics["duplicates"], metrics["localized"]), (1, 1, 1))

    def test_reviewer_root_cannot_override_operator_judgments(self):
        metrics = classify(TRUTH, [
            finding("000000c1", root="different"),
            finding("000000c2", root="different"),
            finding("000000c3", root=None),
            finding("000000c4", root=None),
            finding("000000c5", acceptance=False),
        ])
        self.assertEqual((metrics["tp"], metrics["fp"], metrics["duplicates"]), (0, 3, 1))
        self.assertEqual(metrics["localized"], 0)
        self.assertEqual(metrics["distinct_root_precision"], 0)
        true_match = classify(TRUTH, [finding("000000c6", claims={"root": "different"})])
        self.assertEqual(true_match["tp"], 1)

    def test_severity_and_cross_file_claims_have_separate_outcomes(self):
        for claims, expected in (
            ({"severity": "low", "cross_file": True}, (0, 1)),
            ({"severity": "high", "cross_file": None}, (1, 0)),
            ({}, (1, 1)),
        ):
            with self.subTest(claims=claims):
                metrics = classify(TRUTH, [finding("000000c1", claims=claims)])
                self.assertEqual((metrics["severity_recall"], metrics["cross_file_recall"]), expected)
        self.assertIsNone(classify({**TRUTH, "cross_file": False}, [])["cross_file_recall"])

    def test_gate_outcome_is_independent_of_findings(self):
        for outcome, expected in (("blocked", 1), ("passed", 0)):
            gate = {"kind": "gate", "outcome": outcome}
            self.assertEqual(classify(None, [gate])["false_blocks"], expected)
            self.assertIsNone(classify(TRUTH, [gate])["false_blocks"])
        metrics = classify(None, [finding("000000c1")])
        self.assertEqual(metrics["fp"], 1)
        self.assertIsNone(metrics["false_blocks"])

    def test_empty_denominators_and_missing_detections(self):
        clean = classify(None, [])
        self.assertEqual((clean["tp"], clean["fp"], clean["duplicates"], clean["localized"]), (0, 0, 0, 0))
        for field in ("distinct_root_precision", "severity_recall", "cross_file_recall", "false_blocks"):
            self.assertIsNone(clean[field])
        missing = classify(TRUTH, [])
        self.assertIsNone(missing["distinct_root_precision"])
        self.assertEqual((missing["severity_recall"], missing["cross_file_recall"]), (0, 0))

    def test_disputed_labels_require_agreement_to_publish(self):
        agreed = finding("000000c1")
        agreed["operator_label"] = {
            "disputed": True,
            "judgments": [judgment("op-a"), judgment("op-b")],
        }
        resolved = classify(TRUTH, [agreed])
        self.assertTrue(resolved["comparison_published"])
        self.assertEqual(resolved["tp"], 1)
        for second in (judgment("op-b", "different"), judgment("op-b", acceptance=False)):
            disputed = deepcopy(agreed)
            disputed["operator_label"]["judgments"][1] = second
            metrics = classify(TRUTH, [finding("000000c2"), disputed, finding("000000c0", acceptance=None)])
            self.assertFalse(metrics["comparison_published"])
            self.assertEqual(metrics["unresolved_labels"], 2)
            self.assertEqual(metrics["unresolved_occurrences"], ["000000c0", "000000c1"])
            for field in (
                "tp", "fp", "duplicates", "localized", "distinct_root_precision",
                "severity_recall", "cross_file_recall", "false_blocks",
            ):
                self.assertIsNone(metrics[field])

    def test_rejects_reviewer_truth_id_and_experiment_metadata(self):
        for location, field in (
            ((), "provider"),
            (("reviewer",), "model"),
            (("reviewer", "claims"), "truth_id"),
            (("operator_label",), "arm"),
        ):
            with self.subTest(field=field):
                record = finding("000000c1")
                target = record
                for key in location:
                    target = target[key]
                target[field] = "hidden"
                with self.assertRaises(ValueError):
                    classify(TRUTH, [record])

    def test_rejects_nonopaque_occurrence_ids_before_reporting_unresolved_labels(self):
        for occurrence in ("full/model-v1", "private\nreviewer prose", "1234567", "a" * 65, "DEADBEEF"):
            with self.subTest(occurrence=occurrence), self.assertRaisesRegex(ValueError, "occurrence ID"):
                classify(TRUTH, [finding(occurrence, acceptance=None)])

    def test_rejects_padded_and_control_character_operator_aliases(self):
        for alias in (" op-a ", "op\n-a", "op\x00-a", "op\u200b-a"):
            record = finding("000000c1")
            record["operator_label"] = {
                "disputed": True,
                "judgments": [judgment("op-a"), judgment(alias)],
            }
            with self.subTest(alias=alias), self.assertRaisesRegex(ValueError, "operator judgment"):
                classify(TRUTH, [record])

    def test_rejects_malformed_bundles(self):
        repeated = finding("000000c1")
        gate = {"kind": "gate", "outcome": "passed"}
        for records in (
            [repeated, deepcopy(repeated)],
            [gate, deepcopy(gate)],
            [{"kind": "gate", "outcome": "unknown"}],
            [finding(" ")],
            [finding("000000c1", claims={"line": True})],
            [finding("000000c1", claims={"path": "../outside.ts"})],
            [finding("000000c1", claims={"cross_file": 1})],
            [{**finding("000000c1"), "operator_label": {"disputed": True, "judgments": [judgment("op-a")]}}],
            [{**finding("000000c1"), "operator_label": {
                "disputed": True, "judgments": [judgment("op-a"), judgment("op-a")],
            }}],
            [{**finding("000000c1"), "operator_label": {
                "disputed": False, "judgments": [{**judgment("op-a"), "acceptance": 1}],
            }}],
            [None],
        ):
            invalid: Any = records
            with self.subTest(records=records), self.assertRaises(ValueError):
                classify(TRUTH, invalid)
        for truth in ({**TRUTH, "line": 0}, {**TRUTH, "severity": None}, {**TRUTH, "extra": 1}):
            with self.assertRaises(ValueError):
                classify(truth, [])
