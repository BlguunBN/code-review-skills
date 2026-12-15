"""V5 D3 challenge tests: independent adjudication and invariant levels."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "code-quality-gate" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import challenge
import providers
import review_findings


def make_finding(**overrides):
    finding = review_findings.make_finding(
        "x-rule", "src/a.ts", "handler", 12, title="bad thing",
        impact="impact", evidence="evidence", remediation="fix it",
        severity="high", category="security", source="review-v5", native_id="n1")
    finding.update({"snapshot_id": "snap-1", "session_id": "sess-a",
                    "model": "m1", "reviewer": "alice"})
    finding.update(overrides)
    return finding


def make_challenge(finding, **overrides):
    base = {"session_id": "sess-b", "model": "m2", "reviewer": "bob",
            "fingerprint": finding["fingerprint"], "snapshot_id": "snap-1",
            "line": finding["line"], "decision": "supported",
            "citations": ["src/a.ts:12"], "unresolved_uncertainties": []}
    base.update(overrides)
    return base


def requirement(**overrides):
    base = {"distinct_model": True, "snapshot_id": "snap-1"}
    base.update(overrides)
    return base


def invariant_record(**overrides):
    base = {"path": "src/a.ts", "boundary": "tenant", "entrypoint": "handler",
            "invariant": "users only see own rows",
            "authorization_decision": "allowed",
            "affected_callers": ["src/b.ts"], "data_access_paths": ["db.users"],
            "negative_tests": ["test_cross_tenant_denied"],
            "unresolved_uncertainties": [], "fingerprint": "fp-1",
            "snapshot_id": "snap-1"}
    base.update(overrides)
    return base


class DecideTests(unittest.TestCase):

    def test_decisive_same_session_unresolved(self):
        finding, review, policy = make_finding(), None, requirement()
        review = make_challenge(finding)
        review["session_id"] = finding["session_id"]
        self.assertEqual(challenge.decide(finding, review, policy), "unresolved")

    def test_distinct_supported(self):
        finding = make_finding()
        self.assertEqual(challenge.decide(finding, make_challenge(finding), requirement()), "supported")

    def test_distinct_disputed(self):
        finding = make_finding()
        review = make_challenge(finding, decision="disputed")
        self.assertEqual(challenge.decide(finding, review, requirement()), "disputed")

    def test_same_model_alias_unresolved_when_distinct_required(self):
        finding = make_finding(model="alias-a")
        review = make_challenge(finding, model="real-a")
        policy = requirement(canonical_models={"alias-a": "real-a"})
        self.assertEqual(challenge.decide(finding, review, policy), "unresolved")

    def test_same_model_allowed_when_distinct_not_required(self):
        finding = make_finding()
        review = make_challenge(finding, model="m1")
        self.assertEqual(challenge.decide(finding, review, {"snapshot_id": "snap-1"}), "supported")

    def test_unsupported_refutation_unresolved(self):
        finding = make_finding()
        review = make_challenge(finding, citations=[])
        self.assertEqual(challenge.decide(finding, review, requirement()), "unresolved")

    def test_conflicting_fingerprint_unresolved(self):
        finding = make_finding()
        review = make_challenge(finding, fingerprint="other-fp")
        self.assertEqual(challenge.decide(finding, review, requirement()), "unresolved")

    def test_conflicting_occurrence_unresolved(self):
        finding = make_finding()
        review = make_challenge(finding, occurrences=[{"fingerprint": "nope"}])
        self.assertEqual(challenge.decide(finding, review, requirement()), "unresolved")

    def test_changed_line_unresolved(self):
        finding = make_finding()
        review = make_challenge(finding, line=finding["line"] + 5)
        self.assertEqual(challenge.decide(finding, review, requirement()), "unresolved")

    def test_unresolved_uncertainty_unresolved(self):
        finding = make_finding()
        review = make_challenge(finding, unresolved_uncertainties=["cannot tell"])
        self.assertEqual(challenge.decide(finding, review, requirement()), "unresolved")

    def test_snapshot_mismatch_unresolved(self):
        finding = make_finding()
        review = make_challenge(finding, snapshot_id="snap-old")
        self.assertEqual(challenge.decide(finding, review, requirement()), "unresolved")

    def test_same_reviewer_unresolved(self):
        finding = make_finding()
        review = make_challenge(finding, reviewer="alice")
        self.assertEqual(challenge.decide(finding, review, requirement()), "unresolved")

    def test_source_investigation_required_for_independent_evidence(self):
        finding = make_finding()
        policy = requirement(require_source_investigation=True)
        self.assertEqual(challenge.decide(finding, make_challenge(finding), policy), "unresolved")
        copied = make_challenge(finding, source_investigation=["src/a.ts:12"])
        self.assertEqual(challenge.decide(finding, copied, policy), "unresolved")
        independent = make_challenge(finding, source_investigation=[
            {"path": "src/a.ts", "line": 12},
            {"path": "src/caller.ts", "line": 4}])
        self.assertEqual(challenge.decide(finding, independent, policy), "supported")
        for bad_entry in ("../outside.ts:1", "src/b.ts:0", "src/b.ts:abc",
                          "C:/secret/x.py:1", "/abs/x.py:1", "src/b.ts",
                          {"path": "src/b.ts"}, {"path": "src/b.ts", "line": 0},
                          {"path": "src/b.ts", "lines": []}):
            with self.subTest(entry=bad_entry):
                bad = make_challenge(finding, source_investigation=[bad_entry])
                self.assertEqual(challenge.decide(finding, bad, policy), "unresolved")

    def test_same_model_family_alias_unresolved(self):
        finding = make_finding(model="alias-a")
        review = make_challenge(finding, model="alias-b")
        policy = requirement(canonical_models={"alias-a": "real-a", "alias-b": "real-b"},
                             model_families={"real-a": "family-1", "real-b": "family-1"})
        self.assertEqual(challenge.decide(finding, review, policy), "unresolved")

    def test_malformed_inputs_unresolved_never_raises(self):
        finding = make_finding()
        for bad_finding, bad_challenge in [
                (None, make_challenge(finding)), (finding, None),
                (finding, "nope"), ({}, make_challenge(finding)),
                (finding, make_challenge(finding, citations="src/a.ts"))]:
            with self.subTest(finding=bad_finding, challenge=bad_challenge):
                self.assertEqual(challenge.decide(bad_finding, bad_challenge, requirement()), "unresolved")

    def test_decide_never_mutates_inputs(self):
        import copy
        finding = make_finding()
        review = make_challenge(finding)
        before_f, before_r = copy.deepcopy(finding), copy.deepcopy(review)
        challenge.decide(finding, review, requirement())
        self.assertEqual(finding, before_f)
        self.assertEqual(review, before_r)


class InvariantLevelTests(unittest.TestCase):

    def test_decisive_path_only_is_file(self):
        self.assertEqual(challenge.invariant_level({"path": "a.ts"}, {}), "file")

    def test_no_path_is_none(self):
        self.assertEqual(challenge.invariant_level({}, {}), "none")
        self.assertEqual(challenge.invariant_level(None, {}), "none")

    def test_full_record_is_invariant(self):
        self.assertEqual(challenge.invariant_level(invariant_record(), {}), "invariant")

    def test_matching_receipt_is_dynamic(self):
        receipts = {"test_cross_tenant_denied": {
            "status": "passed", "assertion": "test_cross_tenant_denied",
            "fingerprint": "fp-1", "snapshot_id": "snap-1"}}
        self.assertEqual(challenge.invariant_level(invariant_record(), receipts), "dynamic")

    def test_prose_dynamic_claim_stays_invariant(self):
        record = invariant_record(prose="we ran the test and it passed")
        self.assertEqual(challenge.invariant_level(record, {}), "invariant")

    def test_invented_test_receipt_not_dynamic(self):
        receipts = {"invented_test": {"status": "passed", "fingerprint": "fp-1"}}
        self.assertEqual(challenge.invariant_level(invariant_record(), receipts), "invariant")

    def test_failed_or_mismatched_receipt_not_dynamic(self):
        for receipt in ({"status": "failed", "fingerprint": "fp-1"},
                        {"status": "passed", "fingerprint": "other"},
                        {"status": "passed", "snapshot_id": "snap-old"}):
            with self.subTest(receipt=receipt):
                receipts = {"test_cross_tenant_denied": receipt}
                self.assertEqual(challenge.invariant_level(invariant_record(), receipts), "invariant")

    def test_missing_fields_stay_file(self):
        for field in ("boundary", "entrypoint", "invariant", "authorization_decision",
                      "affected_callers", "data_access_paths", "negative_tests"):
            record = invariant_record()
            del record[field]
            with self.subTest(missing=field):
                self.assertEqual(challenge.invariant_level(record, {}), "file")

    def test_bad_authorization_decision_stays_file(self):
        self.assertEqual(challenge.invariant_level(
            invariant_record(authorization_decision="maybe"), {}), "file")

    def test_unresolved_uncertainties_stay_file(self):
        self.assertEqual(challenge.invariant_level(
            invariant_record(unresolved_uncertainties=["unknown"]), {}), "file")

    def test_unresolved_citation_stays_file(self):
        self.assertEqual(challenge.invariant_level(
            invariant_record(citations=["src/evil.ts"]), {}), "file")

    def test_resolved_citation_is_invariant(self):
        self.assertEqual(challenge.invariant_level(
            invariant_record(citations=["db.users"]), {}), "invariant")


class MaterialTests(unittest.TestCase):

    def test_material_high_critical_blocking(self):
        self.assertTrue(review_findings.is_material(make_finding(severity="high")))
        self.assertTrue(review_findings.is_material(make_finding(severity="critical")))
        self.assertTrue(review_findings.is_material({"severity": "low", "blocking": True}))
        self.assertFalse(review_findings.is_material(make_finding(severity="low", blocking=False)))
        self.assertFalse(review_findings.is_material(None))
        self.assertFalse(review_findings.is_material("nope"))

    def test_provider_helper_delegates_without_mutation(self):
        import copy
        finding = make_finding()
        review = make_challenge(finding)
        before = copy.deepcopy(finding)
        self.assertEqual(providers.challenge_decision(finding, review, requirement()), "supported")
        self.assertEqual(finding, before)


class Round1FixTests(unittest.TestCase):

    def test_evil_citation_unresolved(self):
        finding = make_finding()
        for citations in (["src/evil.ts:999"], ["README.md"], [{"path": "src/evil.ts", "line": 999}]):
            with self.subTest(citations=citations):
                review = make_challenge(finding, citations=citations)
                self.assertEqual(challenge.decide(finding, review, requirement()), "unresolved")

    def test_foreign_or_malformed_occurrence_unresolved(self):
        finding = make_finding()
        for occurrences in ([{"line": 99, "source": "review-v5", "native_id": "n1"}],
                            [{"native_id": "zzz"}], [{}], [5], [None]):
            with self.subTest(occurrences=occurrences):
                review = make_challenge(finding, occurrences=occurrences)
                self.assertEqual(challenge.decide(finding, review, requirement()), "unresolved")

    def test_type_juggled_line_unresolved(self):
        finding = make_finding()
        for line in ("12", None, True):
            with self.subTest(line=line):
                review = make_challenge(finding, line=line)
                self.assertEqual(challenge.decide(finding, review, requirement()), "unresolved")

    def test_padded_session_same_after_strip_unresolved(self):
        finding = make_finding()
        review = make_challenge(finding, session_id=" sess-a ")
        self.assertEqual(challenge.decide(finding, review, requirement()), "unresolved")

    def test_nondict_requirement_and_nonbool_distinct_unresolved(self):
        finding = make_finding()
        self.assertEqual(challenge.decide(finding, make_challenge(finding), None), "unresolved")
        self.assertEqual(challenge.decide(
            finding, make_challenge(finding), requirement(distinct_model="yes")), "unresolved")

    def test_dynamic_requires_record_and_receipt_identity(self):
        bare = {"test_cross_tenant_denied": {"status": "passed"}}
        self.assertEqual(challenge.invariant_level(invariant_record(), bare), "invariant")
        record = invariant_record()
        del record["fingerprint"]
        receipts = {"test_cross_tenant_denied": {
            "status": "passed", "fingerprint": "other-fp", "snapshot_id": "snap-1"}}
        self.assertEqual(challenge.invariant_level(record, receipts), "invariant")

    def test_invented_citation_with_receipt_stays_file(self):
        receipts = {"invented_test": {
            "status": "passed", "fingerprint": "fp-1", "snapshot_id": "snap-1"}}
        self.assertEqual(challenge.invariant_level(
            invariant_record(citations=["invented_test"]), receipts), "file")

    def test_is_material_normalizes_and_uses_gate(self):
        self.assertTrue(review_findings.is_material({"severity": " HIGH ", "blocking": False}))
        self.assertTrue(review_findings.is_material(
            {"severity": "medium", "category": "security", "blocking": False}))


if __name__ == "__main__":
    unittest.main()
