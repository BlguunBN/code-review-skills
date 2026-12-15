"""V5 D6 release qualification tests (evals/v5_release.py)."""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import v5_metrics  # noqa: E402
import v5_release  # noqa: E402
import v5_trial  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "v5_release.py"
ARMS = ("plain", "context", "full")
IDENTITY = {"provider": "synthetic", "model": "reviewer", "revision": "rev-1",
            "effort": "medium", "tool_access": ["read"]}
PROMPTS = {"plain": "a" * 64, "context": "b" * 64, "full": "c" * 64}


def contrast(arm):
    return {
        "arm": arm,
        "baseline": "plain",
        "claim_allowed": True,
        "effect": 0.25,
        "precision_regression": False,
        "confidence_interval": {"level": 0.95, "lower": 0.1, "upper": 0.4},
    }


def valid_metrics(**overrides):
    metrics = {
        "critical_recall": 0.9,
        "high_recall": 0.85,
        "precision": 0.9,
        "localization_among_true_positives": 0.95,
        "cross_file_recall": 0.8,
        "clean_false_block_rate": 0.01,
        "completion_rate": 0.99,
        "duplicate_share": 0.05,
    }
    metrics.update(overrides)
    return metrics


def valid_evidence(**overrides):
    evidence = {
        "fixture_pass": False,
        "sealed_results": {"complete": True, "count": 150, "sealed_only": True},
        "preview": {"status": "complete", "packet_sha256": "a" * 64},
        "custody": {"sealed_manifest_sha256": "c" * 64, "operator": "operator-a",
                    "environment": "separate-account"},
        "required_qualifications": [
            {"backend": "podman", "language": "python"},
            {"backend": "docker", "language": "typescript"},
        ],
        "qualifications": [
            {"backend": "podman", "language": "python", "qualified": True, "fresh": True},
            {"backend": "docker", "language": "typescript", "qualified": True, "fresh": True},
        ],
        "graph": {"qualified": True, "backend": "openqodex", "languages": ["python", "typescript"]},
        "controls_available": True,
        "budget_parity": True,
        "paired": {
            "context_vs_plain": contrast("context"),
            "full_vs_plain": contrast("full"),
        },
        "metrics": valid_metrics(),
        "context_metrics": valid_metrics(),
        "distinct_model_trial": False,
        "profile_requires_distinct_model": False,
    }
    evidence.update(overrides)
    return evidence


def write_trial_dir(root):
    cases = []
    for family_index in range(30):
        family = f"f{family_index:02d}"
        for slot, severity in enumerate(("critical", "high", "medium", "low", "clean")):
            case_id = f"{family_index * 5 + slot + 1:08x}"
            truth = None if severity == "clean" else {
                "root": f"root-{family}",
                "path": "src/change.ts",
                "line": 8,
                "severity": severity,
                "cross_file": severity == "critical",
            }
            cases.append((case_id, family, truth))
    inventory = sorted(
        ({"id": case_id, "family": family, "split": "sealed", "truth": truth}
         for case_id, family, truth in cases),
        key=lambda item: item["id"],
    )
    digest = hashlib.sha256(
        json.dumps(inventory, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    ids = [case_id for case_id, _, _ in cases]
    jobs = v5_trial.assign(ids, 17)
    by_id = {case_id: (family, truth) for case_id, family, truth in cases}
    results = []
    labels = []
    for case_id, arm in jobs:
        _, truth = by_id[case_id]
        if truth is None:
            decisions = [{"kind": "gate", "outcome": "passed"}]
        elif arm != "plain" or case_id == ids[0]:
            decisions = [{
                "kind": "finding",
                "id": "abcdef12",
                "reviewer": {"text": "synthetic finding", "claims": dict(truth)},
                "operator_label": {
                    "disputed": False,
                    "judgments": [{"operator_id": "operator-a", "root": truth["root"],
                                   "acceptance": True}],
                },
            }]
        else:
            decisions = []
        labels.append({"case_id": case_id, "arm": arm, "decisions": decisions})
        results.append({
            "case_id": case_id,
            "arm": arm,
            "candidate_sha256": "a" * 64,
            "status": "complete",
            "attempts": [{"kind": "initial", "status": "complete", "input_tokens": 10,
                          "output_tokens": 5, "wall_seconds": 1, "cost_usd": 0.0}],
            "identity": dict(IDENTITY),
            "prompt_sha256": PROMPTS[arm],
            "response": "",
        })
    rows = v5_trial.ledger(jobs, results)
    root.mkdir(parents=True)
    v5_trial.write_trial(
        root / "trial.json",
        seed=17,
        arms={arm: {**IDENTITY, "prompt_sha256": PROMPTS[arm]} for arm in ARMS},
        source_inventory_sha256=digest,
    )
    (root / "key.json").write_text(
        json.dumps({"schema_version": 1, "inventory": inventory}), encoding="utf-8")
    (root / "ledger.json").write_text(json.dumps(rows), encoding="utf-8")
    (root / "labels.json").write_text(json.dumps(labels), encoding="utf-8")


def trial_evidence(root):
    manifest = json.loads((root / "trial" / "trial.json").read_text(encoding="utf-8"))
    digest = manifest["source_inventory_sha256"]
    return {
        "trial_dir": "trial",
        "preview": {"status": "complete", "packet_sha256": "b" * 64},
        "custody": {"sealed_manifest_sha256": digest, "operator": "operator-a",
                    "environment": "separate-account"},
        "required_qualifications": [
            {"backend": "podman", "language": "python"},
            {"backend": "docker", "language": "typescript"},
        ],
        "qualifications": [
            {"backend": "podman", "language": "python", "qualified": True, "fresh": True},
            {"backend": "docker", "language": "typescript", "qualified": True, "fresh": True},
        ],
        "graph": {"qualified": True, "backend": "openqodex", "languages": ["python", "typescript"]},
        "controls_available": True,
        "budget_parity": True,
        "profile_requires_distinct_model": False,
        "distinct_model_trial": False,
    }


class ReleaseStatusTests(unittest.TestCase):

    def test_decisive_fixture_pass_never_supports_live_claims(self):
        result = v5_release.release_status({"fixture_pass": True})
        self.assertFalse(result["quality_claim"])
        self.assertFalse(result["hostile_ready"])
        self.assertFalse(result["context_claim"])
        self.assertFalse(result["preview_ready"])
        self.assertIn("sealed-results", result["missing"])

    def test_valid_evidence_all_claims_true(self):
        result = v5_release.release_status(valid_evidence())
        self.assertTrue(result["preview_ready"])
        self.assertTrue(result["hostile_ready"])
        self.assertTrue(result["context_claim"])
        self.assertTrue(result["quality_claim"])
        self.assertFalse(result["release_qualified"])
        self.assertEqual(result["evidence_source"], "operator-supplied")
        self.assertIn("HOSTILE_QUALIFIED", result["labels"])
        self.assertIn("QUALITY_ESTABLISHED", result["labels"])
        self.assertNotIn("RELEASE_QUALIFIED", result["labels"])
        self.assertEqual(result["missing"], [])

    def test_release_qualified_requires_sealed_trial_source(self):
        result = v5_release.release_status(valid_evidence(), evidence_source="sealed-trial")
        self.assertTrue(result["release_qualified"])
        self.assertIn("RELEASE_QUALIFIED", result["labels"])
        self.assertEqual(result["evidence_source"], "sealed-trial")

        fixture_source = v5_release.release_status(valid_evidence(), evidence_source="fixture")
        self.assertFalse(fixture_source["release_qualified"])
        self.assertIn("FIXTURE_VALIDATED", fixture_source["labels"])
        self.assertNotIn("RELEASE_QUALIFIED", fixture_source["labels"])

    def test_unqualified_labels_are_explicit(self):
        result = v5_release.release_status({"fixture_pass": True}, evidence_source="fixture")
        self.assertEqual(
            [label for label in result["labels"] if label != "CONTEXT_NOT_ESTABLISHED"],
            ["FIXTURE_VALIDATED", "HOSTILE_QUALIFICATION_PENDING",
             "QUALITY_NOT_ESTABLISHED"],
        )
        self.assertNotIn("PREVIEW_READY", result["labels"])
        self.assertNotIn("RELEASE_QUALIFIED", result["labels"])

    def test_sealed_count_requires_holdout_scale(self):
        for count, allowed in ((60, False), (149, False), (150, True)):
            evidence = valid_evidence(sealed_results={
                "complete": True, "count": count, "sealed_only": True})
            result = v5_release.release_status(evidence)
            with self.subTest(count=count):
                self.assertEqual(result["quality_claim"], allowed)
                if not allowed:
                    self.assertIn("sealed-results", result["missing"])

    def test_context_only_success(self):
        evidence = valid_evidence()
        evidence["paired"]["full_vs_plain"] = {**contrast("full"), "claim_allowed": False}
        result = v5_release.release_status(evidence)
        self.assertTrue(result["context_claim"])
        self.assertFalse(result["quality_claim"])

    def test_unavailable_controls(self):
        result = v5_release.release_status(valid_evidence(controls_available=False))
        self.assertFalse(result["hostile_ready"])
        self.assertFalse(result["quality_claim"])
        self.assertIn("controls", result["missing"])

    def test_skewed_budget_parity(self):
        result = v5_release.release_status(valid_evidence(budget_parity=False))
        self.assertFalse(result["quality_claim"])
        self.assertIn("budget-parity", result["missing"])

    def test_negative_full_result(self):
        evidence = valid_evidence()
        evidence["paired"]["full_vs_plain"] = {**contrast("full"), "effect": -0.1}
        result = v5_release.release_status(evidence)
        self.assertFalse(result["quality_claim"])

    def test_missing_interval_or_precision_flag_fails_closed(self):
        for mutator in (
            lambda entry: {key: value for key, value in entry.items() if key != "confidence_interval"},
            lambda entry: {**entry, "confidence_interval": {"level": 0.95, "lower": 0.0, "upper": 0.4}},
            lambda entry: {**entry, "confidence_interval": {"lower": 0.1}},
            lambda entry: {**entry, "confidence_interval": {"level": 0.5, "lower": 0.1, "upper": 0.4}},
            lambda entry: {**entry, "confidence_interval": {"level": 0.95, "lower": 0.2, "upper": 0.1}},
            lambda entry: {key: value for key, value in entry.items() if key != "precision_regression"},
            lambda entry: {**entry, "precision_regression": True},
            lambda entry: {**entry, "claim_allowed": False},
        ):
            evidence = valid_evidence()
            evidence["paired"]["full_vs_plain"] = mutator(contrast("full"))
            with self.subTest(evidence=evidence["paired"]["full_vs_plain"]):
                result = v5_release.release_status(evidence)
                self.assertFalse(result["quality_claim"])
                self.assertIn("paired-full", result["missing"])

    def test_missing_or_non_numeric_metrics_fail_thresholds(self):
        evidence = valid_evidence()
        evidence["metrics"] = {key: value for key, value in valid_metrics().items()
                               if key != "completion_rate"}
        result = v5_release.release_status(evidence)
        self.assertFalse(result["quality_claim"])
        self.assertIn("threshold:completion_rate", result["missing"])

        evidence = valid_evidence()
        evidence["metrics"] = valid_metrics(precision=True)
        result = v5_release.release_status(evidence)
        self.assertFalse(result["quality_claim"])
        self.assertIn("threshold:precision", result["missing"])

    def test_uses_real_summarize_metric_names(self):
        evidence = valid_evidence()
        evidence["metrics"] = valid_metrics(localization_among_true_positives=0.0, completion_rate=0.0)
        result = v5_release.release_status(evidence)
        self.assertFalse(result["quality_claim"])
        self.assertIn("threshold:localization_among_true_positives", result["missing"])
        self.assertIn("threshold:completion_rate", result["missing"])

    def test_context_metrics_are_independent(self):
        evidence = valid_evidence(context_metrics=valid_metrics(precision=0.1))
        result = v5_release.release_status(evidence)
        self.assertTrue(result["quality_claim"])
        self.assertFalse(result["context_claim"])
        self.assertIn("context-threshold:precision", result["missing"])

    def test_missing_context_metrics_fails_closed(self):
        for mutator in (
            lambda item: {key: value for key, value in item.items() if key != "context_metrics"},
            lambda item: {**item, "context_metrics": None},
        ):
            with self.subTest(evidence=mutator(valid_evidence())):
                result = v5_release.release_status(mutator(valid_evidence()))
                self.assertFalse(result["context_claim"])
                self.assertIn("context-metrics", result["missing"])

    def test_context_claim_requires_budget_parity(self):
        result = v5_release.release_status(valid_evidence(budget_parity=False))
        self.assertFalse(result["context_claim"])
        self.assertFalse(result["quality_claim"])
        self.assertIn("budget-parity", result["missing"])

    def test_stale_qualification(self):
        evidence = valid_evidence(qualifications=[
            {"backend": "podman", "language": "python", "qualified": True, "fresh": False},
            {"backend": "docker", "language": "typescript", "qualified": True, "fresh": True}])
        result = v5_release.release_status(evidence)
        self.assertFalse(result["hostile_ready"])
        self.assertIn("qualification", result["missing"])

    def test_qualification_coverage_required(self):
        evidence = valid_evidence(
            required_qualifications=[{"backend": "docker", "language": "typescript"}],
            qualifications=[{"backend": "podman", "language": "python",
                             "qualified": True, "fresh": True}])
        result = v5_release.release_status(evidence)
        self.assertFalse(result["hostile_ready"])
        self.assertFalse(result["quality_claim"])
        self.assertIn("qualification", result["missing"])

    def test_missing_real_graph(self):
        result = v5_release.release_status(valid_evidence(graph={}))
        self.assertFalse(result["hostile_ready"])
        self.assertFalse(result["quality_claim"])
        self.assertIn("real-graph", result["missing"])

    def test_bare_graph_boolean_or_missing_language_rejected(self):
        for graph in (True, {"qualified": True}, {"qualified": True, "backend": "oq",
                                                   "languages": ["python"]}):
            with self.subTest(graph=graph):
                result = v5_release.release_status(valid_evidence(graph=graph))
                self.assertFalse(result["quality_claim"])
                self.assertIn("real-graph", result["missing"])

    def test_custody_evidence_required_for_live_claims(self):
        for custody in (None, {}, {"sealed_manifest_sha256": "short"},
                        {"sealed_manifest_sha256": "c" * 64, "operator": "", "environment": "x"}):
            evidence = valid_evidence()
            if custody is None:
                evidence.pop("custody", None)
            else:
                evidence["custody"] = custody
            with self.subTest(custody=custody):
                result = v5_release.release_status(evidence)
                self.assertFalse(result["context_claim"])
                self.assertFalse(result["quality_claim"])
                self.assertIn("custody", result["missing"])

    def test_preview_requires_ready_status_and_digest(self):
        for preview in ({"status": "blocked"}, {"status": "complete"},
                        {"status": "complete", "packet_sha256": "short"}):
            with self.subTest(preview=preview):
                result = v5_release.release_status(valid_evidence(preview=preview))
                self.assertFalse(result["preview_ready"])
                self.assertIn("preview", result["missing"])

    def test_distinct_model_required_same_model_trial(self):
        result = v5_release.release_status(valid_evidence(
            profile_requires_distinct_model=True, distinct_model_trial=False))
        self.assertFalse(result["quality_claim"])
        self.assertIn("distinct-model", result["missing"])

    def test_distinct_model_profile_flag_must_be_explicit_bool(self):
        for flag in ("yes", None, 1):
            with self.subTest(flag=flag):
                evidence = valid_evidence()
                evidence.pop("profile_requires_distinct_model", None)
                if flag is not None:
                    evidence["profile_requires_distinct_model"] = flag
                result = v5_release.release_status(evidence)
                self.assertFalse(result["quality_claim"])
                self.assertIn("profile-requires-distinct-model", result["missing"])

    def test_threshold_metric_failure(self):
        evidence = valid_evidence()
        evidence["metrics"] = valid_metrics(precision=0.5)
        result = v5_release.release_status(evidence)
        self.assertFalse(result["quality_claim"])
        self.assertIn("threshold:precision", result["missing"])

    def test_eight_thresholds_match_metrics_targets(self):
        self.assertEqual(set(v5_release.THRESHOLDS), set(v5_metrics.TARGETS))
        self.assertEqual(len(v5_release.THRESHOLDS), 8)

    def test_malformed_evidence_never_raises(self):
        for bad in (None, "x", 42, [1], {"sealed_results": "nope"}):
            with self.subTest(evidence=bad):
                result = v5_release.release_status(bad)
                self.assertFalse(result["quality_claim"])
                self.assertTrue(result["missing"])

        class Broken(dict):
            def get(self, key, default=None):
                raise RuntimeError("boom")

        result = v5_release.release_status(Broken())
        self.assertFalse(result["quality_claim"])
        self.assertEqual(result["missing"], ["invalid-evidence:RuntimeError: boom"])


class FixtureAndTrialCliTests(unittest.TestCase):

    def test_fixture_cli_sixty_rows_all_claims_false(self):
        result = subprocess.run([sys.executable, str(SCRIPT), "--fixture"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(len(payload["rows"]), 60)
        self.assertTrue(all(row["fixture"] is True for row in payload["rows"]))
        self.assertEqual({row["arm"] for row in payload["rows"]}, set(ARMS))
        claims = payload["claims"]
        self.assertFalse(claims["quality_claim"])
        self.assertFalse(claims["hostile_ready"])
        self.assertFalse(claims["context_claim"])
        self.assertFalse(claims["preview_ready"])
        self.assertFalse(claims["release_qualified"])
        self.assertEqual(claims["evidence_source"], "fixture")
        self.assertIn("FIXTURE_VALIDATED", claims["labels"])
        self.assertIn("HOSTILE_QUALIFICATION_PENDING", claims["labels"])
        self.assertIn("QUALITY_NOT_ESTABLISHED", claims["labels"])
        self.assertNotIn("RELEASE_QUALIFIED", claims["labels"])

    def test_trial_cli_evaluates_real_frozen_trial(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_trial_dir(root / "trial")
            (root / "evidence.json").write_text(
                json.dumps(trial_evidence(root)), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "--trial", str(root / "evidence.json")],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["rows"], 450)
        claims = payload["claims"]
        self.assertTrue(claims["preview_ready"])
        self.assertTrue(claims["hostile_ready"])
        self.assertTrue(claims["context_claim"])
        self.assertTrue(claims["quality_claim"])
        self.assertTrue(claims["release_qualified"])
        self.assertEqual(claims["evidence_source"], "sealed-trial")
        self.assertIn("RELEASE_QUALIFIED", claims["labels"])
        self.assertNotIn("FIXTURE_VALIDATED", claims["labels"])

    def test_trial_cli_rejects_trial_directory_inside_candidate_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp) / "evidence.json"
            evidence.write_text(json.dumps({"trial_dir": str(Path.cwd())}), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "--trial", str(evidence)],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("outside the candidate repository", result.stderr)

    def test_trial_cli_rejects_fixture_and_incomplete_matrices(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_trial_dir(root / "trial")
            evidence = root / "evidence.json"
            evidence.write_text(json.dumps(trial_evidence(root)), encoding="utf-8")
            copy = root / "trial-fixture"
            shutil.copytree(root / "trial", copy)
            rows = json.loads((copy / "ledger.json").read_text(encoding="utf-8"))
            rows[0]["fixture"] = True
            (copy / "ledger.json").write_text(json.dumps(rows), encoding="utf-8")
            fixture_data = {**trial_evidence(root), "trial_dir": "trial-fixture"}
            fixture_evidence = root / "fixture.json"
            fixture_evidence.write_text(json.dumps(fixture_data), encoding="utf-8")
            rejected = subprocess.run(
                [sys.executable, str(SCRIPT), "--trial", str(fixture_evidence)],
                capture_output=True, text=True)

            incomplete = root / "trial-incomplete"
            shutil.copytree(root / "trial", incomplete)
            labels = json.loads((incomplete / "labels.json").read_text(encoding="utf-8"))
            (incomplete / "labels.json").write_text(json.dumps(labels[:-3]), encoding="utf-8")
            missing_data = {**trial_evidence(root), "trial_dir": "trial-incomplete"}
            missing_evidence = root / "missing.json"
            missing_evidence.write_text(json.dumps(missing_data), encoding="utf-8")
            missing = subprocess.run(
                [sys.executable, str(SCRIPT), "--trial", str(missing_evidence)],
                capture_output=True, text=True)
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("non-fixture", rejected.stderr)
        self.assertEqual(missing.returncode, 2)
        self.assertIn("labels do not cover", missing.stderr)

    def test_trial_cli_trial_errors_are_incomplete_not_claims(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_trial_dir(root / "trial")
            data = trial_evidence(root)
            data["controls_available"] = False
            evidence = root / "evidence.json"
            evidence.write_text(json.dumps(data), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "--trial", str(evidence)],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        claims = json.loads(result.stdout)["claims"]
        self.assertFalse(claims["quality_claim"])
        self.assertIn("controls", claims["missing"])

    def test_live_policy_requires_approval_and_never_claims(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = root / "policy.json"
            bad.write_text(json.dumps({"frozen_assignment": "a.json", "candidate_root": "src"}),
                           encoding="utf-8")
            denied = subprocess.run([sys.executable, str(SCRIPT), "--live", str(bad)],
                                    capture_output=True, text=True)
            self.assertEqual(denied.returncode, 2)
            good = root / "policy.json"
            good.write_text(json.dumps({"frozen_assignment": "a.json", "candidate_root": "src",
                                        "approved": True}), encoding="utf-8")
            allowed = subprocess.run([sys.executable, str(SCRIPT), "--live", str(good)],
                                     capture_output=True, text=True)
            duplicate = root / "duplicate.json"
            duplicate.write_text(
                '{"frozen_assignment":"a.json","candidate_root":"src","approved":true,"approved":true}',
                encoding="utf-8")
            dup = subprocess.run([sys.executable, str(SCRIPT), "--live", str(duplicate)],
                                 capture_output=True, text=True)
            unknown = root / "unknown.json"
            unknown.write_text(json.dumps({"frozen_assignment": "a.json",
                                           "candidate_root": "src", "approved": True,
                                           "extra": "no"}), encoding="utf-8")
            extra = subprocess.run([sys.executable, str(SCRIPT), "--live", str(unknown)],
                                   capture_output=True, text=True)
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        claims = json.loads(allowed.stdout)["claims"]
        self.assertFalse(claims["quality_claim"])
        self.assertFalse(claims["release_qualified"])
        self.assertEqual(claims["evidence_source"], "policy-only")
        self.assertIn("live-run-not-executed", claims["missing"])
        self.assertIn("QUALITY_NOT_ESTABLISHED", claims["labels"])
        self.assertNotIn("RELEASE_QUALIFIED", claims["labels"])
        self.assertEqual(dup.returncode, 2)
        self.assertIn("duplicate JSON key", dup.stderr)
        self.assertEqual(extra.returncode, 2)
        self.assertIn("unknown keys", extra.stderr)


if __name__ == "__main__":
    unittest.main()
