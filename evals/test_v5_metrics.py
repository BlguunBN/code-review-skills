import hashlib
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

from v5_metrics import main, paired, score_trial, summarize


ARMS = ("plain", "context", "full")
FROZEN_IDENTITY = {"provider": "provider", "model": "model", "revision": "rev", "effort": "medium", "tool_access": []}
PROMPT_HASHES = {"plain": "a" * 64, "context": "b" * 64, "full": "c" * 64}


def truth(severity="high", *, cross_file=False, family="family"):
    return {
        "root": f"root-{family}",
        "path": "src/change.ts",
        "line": 8,
        "severity": severity,
        "cross_file": cross_file,
    }


def row(case_id, family, arm, *, severity="high", split="sealed", tp=False, localized=False,
        fp=0, duplicates=0, status="complete", wall=1.0, tokens=10, cost=0.1,
        comparable=True, clean=False, false_block=False, unresolved=0):
    case_truth = None if clean else truth(severity, cross_file=(severity == "critical"), family=family)
    return {
        "case_id": case_id,
        "arm": arm,
        "family": family,
        "split": split,
        "truth": case_truth,
        "status": status,
        "tp": int(tp),
        "fp": fp,
        "duplicates": duplicates,
        "localized": int(localized),
        "severity_recall": int(tp) if not clean and tp else (0 if not clean else None),
        "cross_file_recall": int(tp) if not clean and case_truth["cross_file"] and tp else (0 if not clean and case_truth["cross_file"] else None),
        "false_blocks": int(false_block) if clean else None,
        "unresolved_labels": unresolved,
        "comparison_published": unresolved == 0,
        "wall_seconds": wall,
        "input_tokens": tokens,
        "output_tokens": tokens,
        "cost_usd": cost,
        "comparable": comparable,
        "candidate_sha256": "a" * 64,
        "identity": dict(FROZEN_IDENTITY),
        "prompt_sha256": PROMPT_HASHES[arm],
        "_frozen_identity": dict(FROZEN_IDENTITY),
        "_frozen_prompt_sha256": PROMPT_HASHES[arm],
        "token_budget": "within",
        "wall_budget": "within",
        "fixture": False,
    }


def inventory_for(rows):
    by_case = {}
    for item in rows:
        by_case.setdefault(item["case_id"], {
            "id": item["case_id"],
            "family": item["family"],
            "split": item["split"],
            "truth": item["truth"],
        })
    return sorted(by_case.values(), key=lambda item: item["id"])


def bind_inventory(rows):
    inventory = inventory_for(rows)
    digest = hashlib.sha256(json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return [
        {**item, "_inventory": inventory, "_inventory_sha256": digest, "_inventory_verified": True}
        for item in rows
    ], digest


def trial_envelope(digest):
    return {
        "schema_version": 1,
        "source_inventory_sha256": digest,
        "arms": {
            arm: {**FROZEN_IDENTITY, "prompt_sha256": PROMPT_HASHES[arm]}
            for arm in ARMS
        },
    }


def full_matrix(*, families=30, split="sealed", first_arm_localized=True):
    rows = []
    for index in range(families):
        family = f"f{index:02}"
        for case_num, severity in enumerate(("critical", "high", "medium", "low", "clean")):
            case_id = f"{index * 5 + case_num + 1:08x}"
            clean = severity == "clean"
            for arm in ARMS:
                success = not clean and (arm != "plain" or first_arm_localized)
                rows.append(row(
                    case_id,
                    family,
                    arm,
                    severity="medium" if clean else severity,
                    split=split,
                    tp=success,
                    localized=success,
                    clean=clean,
                    false_block=(arm == "full" and index == 0 and clean),
                ))
    return rows


class MetricsTests(unittest.TestCase):
    def test_empty_timeout_and_false_block_denominators(self):
        self.assertIsNone(summarize([])["precision"])
        self.assertIsNone(summarize([])["recall"])
        timeout = row("00000001", "f", "full", severity="critical", status="timeout", tp=False)
        self.assertEqual(summarize([timeout])["recall"], 0)
        clean = row("00000002", "f", "full", clean=True, false_block=True)
        self.assertEqual(summarize([clean])["clean_false_block_rate"], 1)
        self.assertEqual(summarize([clean])["denominators"]["clean_gate_outcomes"], 1)
        with self.assertRaisesRegex(ValueError, "operator inventory"):
            summarize([{"case_id": "00000003", "arm": "full", "status": "complete"}])
        missing_counts = {key: value for key, value in timeout.items() if key not in ("tp", "fp", "duplicates", "localized", "severity_recall", "cross_file_recall", "false_blocks", "unresolved_labels", "comparison_published")}
        with self.assertRaisesRegex(ValueError, "A4 counts"):
            summarize([missing_counts])

    def test_missing_usage_precision_duplicates_and_latency_are_explicit(self):
        rows = [
            row("00000001", "f1", "full", tp=True, localized=True, fp=1, duplicates=2, wall=4, tokens=12, cost=0.2),
            row("00000002", "f1", "full", status="timeout", tp=False, wall=None, tokens=None, cost=None),
        ]
        result = summarize(rows)
        self.assertAlmostEqual(result["precision"], 0.5)
        self.assertEqual(result["duplicate_share"], 2 / 4)
        self.assertEqual(result["wall_seconds"]["p50"], 4)
        self.assertEqual(result["wall_seconds"]["measured_rows"], 1)
        self.assertEqual(result["tokens"]["input"]["total"], 12)
        self.assertEqual(result["tokens"]["input"]["measured_rows"], 1)
        self.assertEqual(result["cost_usd"]["measured_rows"], 1)

    def test_zero_critical_stratum_is_unknown_not_zero_recall(self):
        result = summarize([row("00000001", "f", "full", severity="high", tp=True, localized=True)])
        self.assertIsNone(result["critical_recall"])
        self.assertIsNone(result["targets_met"]["critical_recall"])

    def test_severity_recall_is_separate_from_root_detection(self):
        item = row("00000001", "f", "full", severity="high", tp=True, localized=True)
        item["severity_recall"] = 0
        result = summarize([item])
        self.assertEqual(result["high_recall"], 1)
        self.assertEqual(result["severity_recall"], 0)

    def test_precision_loss_and_tied_results_do_not_claim_win(self):
        rows = full_matrix()
        rows = [
            {**item, "fp": (2 if item["arm"] == "full" and item["case_id"] == "00000001" else item["fp"])}
            for item in rows
        ]
        bound, _ = bind_inventory(rows)
        result = paired(bound, "full", 17)
        self.assertEqual(result["effect"], 0)
        self.assertFalse(result["claim_allowed"])
        self.assertTrue(result["precision_regression"])
        tied, _ = bind_inventory(full_matrix())
        self.assertFalse(paired(tied, "full", 17)["claim_allowed"])

    def test_bootstrap_claim_requires_inventoried_sealed_comparable_full_matrix(self):
        rows = full_matrix(first_arm_localized=False)
        rows = [
            {**item, "tp": int(item["arm"] != "plain" and item["truth"] is not None),
             "localized": int(item["arm"] != "plain" and item["truth"] is not None),
             "fp": int(item["arm"] == "plain" and item["truth"] is not None),
             "severity_recall": int(item["arm"] != "plain" and item["truth"] is not None) if item["truth"] else None,
             "cross_file_recall": int(item["arm"] != "plain" and item["truth"] is not None and item["truth"]["cross_file"]) if item["truth"] and item["truth"]["cross_file"] else None}
            for item in rows
        ]
        bound, _ = bind_inventory(rows)
        result = paired(bound, "full", 17)
        self.assertTrue(result["claim_allowed"])
        self.assertGreater(result["effect"], 0)
        self.assertGreater(result["confidence_interval"]["lower"], 0)
        self.assertEqual(result["bootstrap_replicates"], 10_000)
        self.assertFalse(paired(rows, "full", 17)["claim_allowed"])
        dev, _ = bind_inventory(full_matrix(split="dev", first_arm_localized=False))
        self.assertFalse(paired(dev, "full", 17)["claim_allowed"])
        small, _ = bind_inventory(full_matrix(families=29, first_arm_localized=False))
        self.assertFalse(paired(small, "full", 17)["claim_allowed"])

    def test_incomplete_matrix_unresolved_labels_and_incomparability_withhold(self):
        bound, _ = bind_inventory(full_matrix(first_arm_localized=False))
        self.assertFalse(paired(bound[:-3], "full", 17)["claim_allowed"])
        self.assertFalse(paired(bound[:-1], "full", 17)["claim_allowed"])
        unresolved = [{**item, "unresolved_labels": 1, "comparison_published": False} for item in bound]
        self.assertFalse(paired(unresolved, "full", 17)["claim_allowed"])
        incomparable = [{**item, "comparable": False} if item["arm"] == "full" else item for item in bound]
        self.assertFalse(paired(incomparable, "full", 17)["claim_allowed"])

    def test_whole_case_omission_and_digest_mismatch_are_rejected_by_cli(self):
        rows = full_matrix(first_arm_localized=False)
        inventory = inventory_for(rows)
        digest = hashlib.sha256(json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        labels = [{"case_id": item["case_id"], "arm": item["arm"], "decisions": []} for item in rows]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "trial.json").write_text(json.dumps(trial_envelope(digest)), encoding="utf-8")
            (root / "key.json").write_text(json.dumps({"schema_version": 1, "inventory": inventory}), encoding="utf-8")
            (root / "ledger.json").write_text(json.dumps(rows), encoding="utf-8")
            (root / "labels.json").write_text(json.dumps(labels), encoding="utf-8")
            valid = score_trial(root, "full", 17)
            self.assertEqual(valid["summaries"]["full"]["assigned"], len(inventory))
            self.assertFalse(valid["contrasts"]["full"]["claim_allowed"])
            (root / "ledger.json").write_text(json.dumps(rows[:-3]), encoding="utf-8")
            (root / "labels.json").write_text(json.dumps(labels[:-3]), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "ledger does not cover"):
                score_trial(root, "full", 17)
            (root / "ledger.json").write_text(json.dumps(rows), encoding="utf-8")
            (root / "labels.json").write_text(json.dumps(labels), encoding="utf-8")
            (root / "trial.json").write_text(json.dumps(trial_envelope("0" * 64)), encoding="utf-8")
            with self.assertRaises(ValueError):
                score_trial(root, "full", 17)
            (root / "trial.json").write_text(json.dumps(trial_envelope(digest)), encoding="utf-8")
            with redirect_stdout(StringIO()):
                self.assertEqual(main([str(root), "--arm", "full", "--seed", "17"]), 0)
            self.assertTrue((root / "summary.json").is_file())
            with redirect_stderr(StringIO()):
                self.assertEqual(main([str(root), "--arm", "full", "--seed", "17"]), 2)

    def test_cli_binds_identity_and_prompt_receipts_to_frozen_trial(self):
        rows = full_matrix(first_arm_localized=False)
        inventory = inventory_for(rows)
        digest = hashlib.sha256(json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        labels = [{"case_id": item["case_id"], "arm": item["arm"], "decisions": []} for item in rows]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "trial.json").write_text(json.dumps(trial_envelope(digest)), encoding="utf-8")
            (root / "key.json").write_text(json.dumps({"schema_version": 1, "inventory": inventory}), encoding="utf-8")
            (root / "ledger.json").write_text(json.dumps(rows), encoding="utf-8")
            (root / "labels.json").write_text(json.dumps(labels), encoding="utf-8")
            changed_identity = [dict(item) for item in rows]
            changed_identity[2]["identity"] = {**FROZEN_IDENTITY, "unfrozen_field": "tampered"}
            (root / "ledger.json").write_text(json.dumps(changed_identity), encoding="utf-8")
            identity_result = score_trial(root, "full", 17)["contrasts"]["full"]
            self.assertIn("ledger identity does not match frozen trial", identity_result["reasons"])

            changed_prompt = [dict(item) for item in rows]
            changed_prompt[2]["prompt_sha256"] = "d" * 64
            (root / "ledger.json").write_text(json.dumps(changed_prompt), encoding="utf-8")
            prompt_result = score_trial(root, "full", 17)["contrasts"]["full"]
            self.assertIn("prompt receipt does not match frozen trial", prompt_result["reasons"])

    def test_cli_classifies_raw_decisions_instead_of_trusting_ledger_metrics(self):
        rows = full_matrix(first_arm_localized=False)
        inventory = inventory_for(rows)
        digest = hashlib.sha256(json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        labels = [{"case_id": item["case_id"], "arm": item["arm"], "decisions": []} for item in rows]
        labels[2]["decisions"] = [{
            "kind": "finding",
            "id": "abcdef12",
            "reviewer": {
                "text": "The changed lookup leaks a record across tenant boundaries.",
                "claims": {
                    "root": "root-f00",
                    "path": "src/change.ts",
                    "line": 8,
                    "severity": "critical",
                    "cross_file": True,
                },
            },
            "operator_label": {
                "disputed": False,
                "judgments": [{"operator_id": "operator-a", "root": "root-f00", "acceptance": True}],
            },
        }]
        rows[2].update({"tp": 0, "fp": 91, "duplicates": 17, "localized": 0, "severity_recall": 0, "cross_file_recall": 0})
        clean_full = next(index for index, item in enumerate(rows) if item["truth"] is None and item["arm"] == "full")
        labels[clean_full]["decisions"] = [{"kind": "gate", "outcome": "blocked"}]
        rows[clean_full]["false_blocks"] = 0
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "trial.json").write_text(json.dumps(trial_envelope(digest)), encoding="utf-8")
            (root / "key.json").write_text(json.dumps({"schema_version": 1, "inventory": inventory}), encoding="utf-8")
            (root / "ledger.json").write_text(json.dumps(rows), encoding="utf-8")
            (root / "labels.json").write_text(json.dumps(labels), encoding="utf-8")
            with redirect_stdout(StringIO()):
                self.assertEqual(main([str(root), "--arm", "full", "--seed", "17"]), 0)
            summary = json.loads((root / "summary.json").read_text(encoding="utf-8"))
            full = summary["summaries"]["full"]
            self.assertEqual(full["denominators"]["true_positives"], 1)
            self.assertEqual(full["denominators"]["false_positives"], 0)
            self.assertEqual(full["precision"], 1)
            self.assertAlmostEqual(full["critical_recall"], 1 / 30)
            self.assertAlmostEqual(full["cross_file_recall"], 1 / 30)
            self.assertEqual(full["clean_false_block_rate"], 1)
            self.assertEqual(full["denominators"]["clean_controls"], 30)
            self.assertEqual(full["denominators"]["clean_gate_outcomes"], 1)


if __name__ == "__main__":
    unittest.main()
