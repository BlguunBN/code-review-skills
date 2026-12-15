"""V5 D4 strict evaluation tests: store.evaluate_v5 reserved records."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "code-quality-gate" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import review_findings
import store

RESERVED = ["v5-context", "v5-challenge", "v5-invariant", "v5-graph", "v5-distinct-model"]


def make_finding(**overrides):
    finding = review_findings.make_finding(
        "x-rule", "src/a.ts", "handler", 12, "t", "i", "e", "r", "high", "security",
        source="review-v5")
    finding["snapshot_id"] = "snap-1"
    finding["session_id"] = "sess-a"
    finding["model"] = "m1"
    finding["reviewer"] = "alice"
    finding.update(overrides)
    return finding


def make_plan(**overrides):
    base = {"plan_id": "plan-1", "snapshot_id": "snap-1",
            "required_checks": list(RESERVED), "surfaces": ["database", "tenant"],
            "paths": ["src/a.ts"], "canonical_models": {}}
    base.update(overrides)
    return base


def v5_step(step_id, role, model, session, findings=None, **data_extra):
    data = {"v5_binding": {"role": role, "model": model, "session_id": session,
                           "provider": "prov", "prompt_sha256": "p",
                           "approval_id": "a1", "command_sha256": "c"},
            "context_delivery": "delivered", "findings": findings or []}
    data.update(data_extra)
    data.setdefault("outcome", "findings" if data["findings"] else "passed")
    return {"id": step_id, "tool": "review-v5", "data": data, "findings": data["findings"]}


def invariant_record(**overrides):
    record = {"path": "src/a.ts", "boundary": "database", "surfaces": ["database", "tenant"],
              "entrypoint": "handler", "invariant": "tenant isolation",
              "authorization_decision": "allowed",
              "affected_callers": ["src/b.ts"], "data_access_paths": ["src/a.ts"],
              "negative_tests": ["neg1"], "fingerprint": "fp-inv",
              "snapshot_id": "snap-1"}
    record.update(overrides)
    return record


def valid_state(challenge_decision="supported", with_negative=True):
    finding = make_finding()
    challenge = {"session_id": "sess-b", "model": "m2", "reviewer": "bob",
                 "fingerprint": finding["fingerprint"], "snapshot_id": "snap-1",
                 "decision": challenge_decision, "citations": ["src/a.ts"]}
    record = invariant_record()
    if not with_negative:
        record["negative_tests"] = []
    receipts = {"neg1": {"status": "passed", "fingerprint": "fp-inv",
                         "snapshot_id": "snap-1", "assertion": "neg1"}}
    steps = {
        "review:primary": v5_step("review:primary", "primary", "m1", "sess-a", [finding]),
        "review:challenger": v5_step("review:challenger", "challenger", "m2", "sess-b", [],
                                     challenges=[challenge], invariant_records=[record],
                                     receipts=receipts),
    }
    return {"v5_context": {"sha256": "a" * 64, "status": "complete",
                           "graph_coverage": {"status": "complete", "qualified": True,
                                              "contract_version": "1",
                                              "languages": ["typescript"]}},
            "steps": steps}


class EvaluateV5Tests(unittest.TestCase):

    def test_valid_pass_all_reserved(self):
        result = store.evaluate_v5(make_plan(), valid_state(), Path("."))
        self.assertEqual(sorted(result), sorted(RESERVED))
        for check_id, record in result.items():
            self.assertEqual(record["status"], "PASS", (check_id, record))
            self.assertTrue(record["verified"], (check_id, record))
            execution = record["execution"]
            self.assertEqual(execution["reference"], f"{check_id}/run-1")
            self.assertEqual(execution["tool"], "review-v5")
            self.assertEqual(execution["exit_code"], 0)
            self.assertIn(execution["outcome"], ("passed", "findings"))
            self.assertIsInstance(execution["artifacts"], list)

    def test_manifest_entry_binds_top_level_challenges(self):
        step = v5_step("review:challenger", "challenger", "m2", "sess-b", [])
        step["challenges"] = [{"fingerprint": "fp-a"}]
        first = store.manifest_entry(step)
        step["challenges"] = [{"fingerprint": "fp-b"}]
        second = store.manifest_entry(step)
        self.assertIsNotNone(first["v5_inputs_sha256"])
        self.assertNotEqual(first["v5_inputs_sha256"], second["v5_inputs_sha256"])

    def test_missing_negative_test_incomplete_unverified(self):
        result = store.evaluate_v5(make_plan(), valid_state(with_negative=False), Path("."))
        self.assertEqual(result["v5-invariant"]["status"], "INCOMPLETE")
        self.assertFalse(result["v5-invariant"]["verified"])

    def test_blocker_disputed_fails_challenge(self):
        result = store.evaluate_v5(
            make_plan(), valid_state(challenge_decision="disputed"), Path("."))
        self.assertEqual(result["v5-challenge"]["status"], "FAIL")
        self.assertFalse(result["v5-challenge"]["verified"])

    def test_stale_packet_context_incomplete(self):
        state = valid_state()
        state["steps"]["review:primary"]["data"]["context_delivery"] = "not-delivered"
        state["steps"]["review:challenger"]["data"]["context_delivery"] = "not-delivered"
        result = store.evaluate_v5(make_plan(), state, Path("."))
        self.assertEqual(result["v5-context"]["status"], "INCOMPLETE")
        self.assertFalse(result["v5-context"]["verified"])

    def test_graph_unqualified_incomplete(self):
        state = valid_state()
        state["v5_context"]["status"] = "unavailable"
        result = store.evaluate_v5(make_plan(), state, Path("."))
        self.assertEqual(result["v5-graph"]["status"], "INCOMPLETE")

    def test_distinct_same_model_incomplete(self):
        state = valid_state()
        state["steps"]["review:challenger"]["data"]["v5_binding"]["model"] = "m1"
        state["steps"]["review:challenger"]["data"]["challenges"][0]["model"] = "m1"
        result = store.evaluate_v5(make_plan(), state, Path("."))
        self.assertEqual(result["v5-distinct-model"]["status"], "INCOMPLETE")

    def test_legacy_plan_no_reserved_returns_empty(self):
        self.assertEqual(
            store.evaluate_v5(make_plan(required_checks=["lint"]), valid_state(), Path(".")), {})

    def test_optional_graph_absent_when_not_required(self):
        plan = make_plan(required_checks=["v5-context"])
        result = store.evaluate_v5(plan, valid_state(), Path("."))
        self.assertEqual(sorted(result), ["v5-context"])

    def test_primary_error_step_challenge_incomplete_even_without_material(self):
        state = valid_state()
        state["steps"]["review:primary"]["data"]["findings"] = []
        state["steps"]["review:primary"]["findings"] = []
        state["steps"]["review:primary"]["data"]["outcome"] = "error"
        result = store.evaluate_v5(make_plan(), state, Path("."))
        self.assertEqual(result["v5-challenge"]["status"], "INCOMPLETE")

    def test_graph_production_status_shape_passes(self):
        state = valid_state()
        state["v5_context"] = {"sha256": "a" * 64, "status": "complete", "mode": "DEEP", "omissions": [],
                               "graph_coverage": {"status": "complete", "qualified": True,
                                                  "contract_version": "1", "languages": ["typescript"]}}
        result = store.evaluate_v5(make_plan(), state, Path("."))
        self.assertEqual(result["v5-graph"]["status"], "PASS")
        unqualified = valid_state()
        unqualified["v5_context"]["graph_coverage"] = {"status": "partial", "qualified": False}
        result = store.evaluate_v5(make_plan(), unqualified, Path("."))
        self.assertEqual(result["v5-graph"]["status"], "INCOMPLETE")
        missing = valid_state()
        missing["v5_context"] = {"sha256": "a" * 64, "status": "complete", "mode": "DEEP", "omissions": []}
        result = store.evaluate_v5(make_plan(), missing, Path("."))
        self.assertEqual(result["v5-graph"]["status"], "INCOMPLETE")

    def test_independent_investigation_plan_requires_source_evidence(self):
        plan = make_plan(require_source_investigation=True)
        result = store.evaluate_v5(plan, valid_state(), Path("."))
        self.assertEqual(result["v5-challenge"]["status"], "INCOMPLETE")
        state = valid_state()
        state["steps"]["review:challenger"]["data"]["challenges"][0]["source_investigation"] = [
            {"path": "src/b.ts", "line": 3}]
        result = store.evaluate_v5(plan, state, Path("."))
        self.assertEqual(result["v5-challenge"]["status"], "PASS")

    def test_distinct_model_aliases_same_family_incomplete(self):
        plan = make_plan(canonical_models={"m1": "real-a", "m2": "real-b"},
                         model_families={"real-a": "family-1", "real-b": "family-1"})
        result = store.evaluate_v5(plan, valid_state(), Path("."))
        self.assertEqual(result["v5-distinct-model"]["status"], "INCOMPLETE")

    def test_manifest_entry_binds_nested_data_findings(self):
        step_a = v5_step("review:primary", "primary", "m1", "sess-a", [])
        step_a["data"]["findings"] = [{"fingerprint": "fp-a"}]
        step_b = v5_step("review:primary", "primary", "m1", "sess-a", [])
        step_b["data"]["findings"] = [{"fingerprint": "fp-b"}]
        entry_a = store.manifest_entry(step_a)
        entry_b = store.manifest_entry(step_b)
        self.assertIsNotNone(entry_a["v5_inputs_sha256"])
        self.assertNotEqual(entry_a["v5_inputs_sha256"], entry_b["v5_inputs_sha256"])

    def test_execution_artifacts_nested_data_used(self):
        state = valid_state()
        state["steps"]["review:primary"]["data"]["artifacts"] = [
            {"reference": "raw/x.json", "sha256": "a" * 64}]
        result = store.evaluate_v5(make_plan(), state, Path("."))
        artifacts = result["v5-context"]["execution"]["artifacts"]
        self.assertIn({"reference": "raw/x.json", "sha256": "a" * 64}, artifacts)

    def test_malformed_inputs_never_raise(self):
        self.assertEqual(store.evaluate_v5(None, None, Path(".")), {})
        result = store.evaluate_v5(make_plan(), {"steps": {"x": 5}, "v5_context": 7}, Path("."))
        self.assertEqual(result["v5-context"]["status"], "INCOMPLETE")
        self.assertEqual(result["v5-challenge"]["status"], "INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
