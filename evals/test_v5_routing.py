"""V5 D1 routing tests: pinned requirements, budgets, candidate selection."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "code-quality-gate" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import routing
import runners


def plan(**overrides):
    base = {"mode": "DEEP", "required_checks": ["secret-scan"], "paths": ["src/x.ts"]}
    base.update(overrides)
    return base


def packet(**overrides):
    base = {"version": 1, "mode": "DEEP", "signals": ["tenant"],
            "packet_sha256": "a" * 64}
    base.update(overrides)
    return base


def candidate(cid, roles, **overrides):
    base = {"id": cid, "roles": list(roles), "consent": True, "level": "test",
            "provider": "local", "model": "m1", "model_family": "fam-1", "priority": 1,
            "est_tokens": 100, "est_seconds": 10, "paid": False}
    base.update(overrides)
    return base


class RouteRequirementTests(unittest.TestCase):

    def test_deep_tenant_requires_challenge_context_invariant(self):
        result = routing.route(plan(), packet(), {}, [])
        self.assertEqual(result["mode"], "DEEP")
        self.assertIn("v5-challenge", result["required"])
        self.assertIn("v5-context", result["required"])
        self.assertIn("v5-invariant", result["required"])
        self.assertNotIn("database-policy-tests", result["required"])
        self.assertNotIn("v5-graph", result["required"])
        self.assertEqual(result["status"], "incomplete")
        self.assertTrue(result["omissions"])

    def test_fast_docs_primary_only_no_challenge(self):
        result = routing.route(plan(mode="FAST"), {}, {}, [])
        self.assertEqual(result["mode"], "FAST")
        self.assertNotIn("v5-challenge", result["required"])
        self.assertEqual([job["role"] for job in result["jobs"]], [])
        self.assertIn("missing role: primary", result["omissions"])

    def test_standard_adds_investigator_and_challenger(self):
        result = routing.route(plan(mode="STANDARD"), {}, {}, [])
        roles = {item.split(": ")[-1] for item in result["omissions"]}
        self.assertEqual(roles, {"primary", "investigator", "challenger"})

    def test_architecture_adds_boundary(self):
        result = routing.route(plan(mode="ARCHITECTURE"), {}, {}, [])
        self.assertIn("missing role: boundary", result["omissions"])

    def test_database_signal_requires_db_tests(self):
        result = routing.route(plan(), packet(signals=["database"]), {}, [])
        self.assertIn("database-policy-tests", result["required"])
        self.assertIn("v5-invariant", result["required"])

    def test_packet_mode_raises_floor(self):
        result = routing.route(plan(mode="FAST"), packet(mode="DEEP"), {}, [])
        self.assertEqual(result["mode"], "DEEP")

    def test_graph_required_policy(self):
        result = routing.route(plan(), packet(), {"graph": "required"}, [])
        self.assertIn("v5-graph", result["required"])
        self.assertIn("missing role: graph", result["omissions"])

    def test_missing_graph_distinct_not_required_by_default(self):
        result = routing.route(plan(), packet(), {"distinct_model": True}, [])
        self.assertIn("v5-distinct-model", result["required"])


class MalformedShapeTests(unittest.TestCase):
    def test_fast_pinned_challenge_requires_challenger(self):
        result = routing.route(
            plan(mode="FAST", required_checks=["v5-challenge"]), {}, {}, [candidate("p", ["primary"])])
        self.assertEqual(result["status"], "incomplete")
        self.assertIn("missing role: challenger", result["omissions"])

    def test_distinct_pinned_same_model_incomplete(self):
        primary = candidate("p", ["primary"], model="m1")
        challenger = candidate("c", ["challenger"], model="m1")
        result = routing.route(
            plan(mode="STANDARD", required_checks=["v5-distinct-model"]), {}, {},
            [primary, challenger])
        self.assertEqual(result["status"], "incomplete")

    def test_distinct_primary_none_model_incomplete(self):
        primary = candidate("p", ["primary"], model=None)
        challenger = candidate("c", ["challenger"], model="m2")
        result = routing.route(
            plan(mode="STANDARD"), {}, {"distinct_model": True}, [primary, challenger])
        self.assertEqual(result["status"], "incomplete")

    def test_huge_int_estimate_ineligible_not_raise(self):
        result = routing.route(
            plan(mode="FAST"), {}, {}, [candidate("huge", ["primary"], est_tokens=10**400)])
        self.assertEqual(result["status"], "incomplete")

    def test_malformed_required_checks_raises(self):
        for bad in ("v5-invariant", 123):
            with self.subTest(required_checks=bad):
                with self.assertRaises(ValueError):
                    routing.route(plan(required_checks=bad), {}, {}, [])


    def test_fast_distinct_model_requires_challenger(self):
        primary = candidate("p", ["primary"], model="m1")
        for policy in ({}, {"distinct_model": True}):
            with self.subTest(policy=policy):
                result = routing.route(
                    plan(mode="FAST", required_checks=["v5-distinct-model"]), {}, policy,
                    [primary])
                self.assertEqual(result["status"], "incomplete")
                self.assertIn("missing role: challenger", result["omissions"])
                result = routing.route(plan(mode="FAST"), {}, policy, [primary]) \
                    if policy else result
                if policy:
                    self.assertEqual(result["status"], "incomplete")

    def test_duplicate_candidate_ids_fill_one_role(self):
        dup_primary = candidate("dup", ["primary"])
        dup_investigator = candidate("dup", ["investigator"])
        result = routing.route(plan(mode="STANDARD"), {}, {},
                               [dup_primary, dup_investigator])
        self.assertEqual([job["role"] for job in result["jobs"]], ["primary"])
        self.assertEqual(result["status"], "incomplete")


class CandidateSelectionTests(unittest.TestCase):

    def test_unauthorized_remote_skipped_for_local(self):
        cheap_remote = candidate("remote-cheap", ["primary"], consent=False,
                                 provider="remote", priority=0)
        local = candidate("local", ["primary"], priority=5)
        result = routing.route(plan(mode="FAST"), {}, {}, [cheap_remote, local])
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["jobs"][0]["candidate_id"], "local")

    def test_priority_then_stable_id(self):
        second = candidate("b-id", ["primary"], priority=1)
        first = candidate("a-id", ["primary"], priority=1)
        low = candidate("z-id", ["primary"], priority=0)
        result = routing.route(plan(mode="FAST"), {}, {}, [second, first, low])
        self.assertEqual(result["jobs"][0]["candidate_id"], "z-id")
        result = routing.route(plan(mode="FAST"), {}, {}, [second, first])
        self.assertEqual(result["jobs"][0]["candidate_id"], "a-id")

    def test_paid_without_approval_skipped(self):
        paid = candidate("paid", ["primary"], paid=True)
        result = routing.route(plan(mode="FAST"), {}, {}, [paid])
        self.assertEqual(result["status"], "incomplete")

    def test_paid_with_approval_selected(self):
        paid = candidate("paid", ["primary"], paid=True)
        result = routing.route(plan(mode="FAST"), {},
                               {"budgets": {"approved": True}}, [paid])
        self.assertEqual(result["status"], "complete")

    def test_unknown_cost_skipped(self):
        unknown = candidate("mystery", ["primary"], est_tokens="lots")
        result = routing.route(plan(mode="FAST"), {}, {}, [unknown])
        self.assertEqual(result["status"], "incomplete")

    def test_trial_seconds_ceiling(self):
        slow = candidate("slow", ["primary"], est_seconds=9999)
        result = routing.route(plan(mode="FAST"), {}, {}, [slow])
        self.assertEqual(result["status"], "incomplete")

    def test_aggregate_budget_exhaustion(self):
        policy = {"budgets": {"aggregate_tokens": 150}}
        primary = candidate("p", ["primary"])
        investigator = candidate("i", ["investigator"])
        challenger = candidate("c", ["challenger"])
        result = routing.route(plan(mode="STANDARD"), {}, policy,
                               [primary, investigator, challenger])
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["budgets"]["reserved_tokens"], 100)
        self.assertEqual(result["budgets"]["remaining_tokens"], 50)

    def test_distinct_model_requires_family_metadata(self):
        primary = candidate("p", ["primary"], model="m1")
        primary.pop("model_family")
        challenger = candidate("c", ["challenger"], model="m2", model_family="fam-2")
        result = routing.route(plan(mode="STANDARD"), {}, {"distinct_model": True},
                               [primary, challenger])
        self.assertEqual(result["status"], "incomplete")

    def test_distinct_model_family_alias_skipped_for_challenger(self):
        candidates = [
            {"id": "p", "provider": "a", "model": "m1", "model_family": "fam-1", "roles": ["primary"],
             "consent": True, "level": "test", "paid": False, "est_tokens": 10, "est_seconds": 1},
            {"id": "c-alias", "provider": "b", "model": "m2", "model_family": "fam-1",
             "roles": ["challenger"], "consent": True, "level": "test", "paid": False,
             "est_tokens": 10, "est_seconds": 1},
            {"id": "c-other", "provider": "c", "model": "m3", "model_family": "fam-2",
             "roles": ["challenger"], "consent": True, "level": "test", "paid": False,
             "est_tokens": 10, "est_seconds": 1},
        ]
        result = routing.route({"mode": "DEEP", "required_checks": ["v5-distinct-model"]},
                               {"mode": "DEEP"}, {"distinct_model": True}, candidates)
        jobs = {job["role"]: job["candidate_id"] for job in result["jobs"]}
        self.assertEqual(jobs.get("challenger"), "c-other")

    def test_distinct_model_challenger(self):
        primary = candidate("p", ["primary"], model="m1")
        same = candidate("same", ["challenger"], model="m1", priority=0)
        diff = candidate("diff", ["challenger"], model="m2", model_family="fam-2", priority=5)
        investigator = candidate("i", ["investigator"])
        result = routing.route(plan(mode="STANDARD"), {}, {"distinct_model": True},
                               [primary, investigator, same, diff])
        challenger = [job for job in result["jobs"] if job["role"] == "challenger"][0]
        self.assertEqual(challenger["candidate_id"], "diff")

    def test_level_read_candidate_rejected_for_investigate(self):
        weak = candidate("weak", ["primary"], level="read")
        result = routing.route(plan(mode="FAST"), {}, {}, [weak])
        self.assertEqual(result["status"], "incomplete")


class PolicyValidationTests(unittest.TestCase):

    def test_validate_defaults(self):
        budgets = routing.validate_policy({})
        self.assertEqual(budgets["max_parallel"], 2)
        self.assertEqual(budgets["aggregate_tokens"], 120000)
        self.assertEqual(budgets["trial_seconds"], 600)

    def test_validate_rejects_bad_shapes(self):
        bad_policies = [
            {"version": 2},
            {"version": "1"},
            {"budgets": {"max_parallel": 0}},
            {"budgets": {"aggregate_tokens": -5}},
            {"budgets": {"trial_seconds": 1.5}},
            {"budgets": {"approved": "yes"}},
            {"budgets": {"surprise": 1}},
            {"graph": "sometimes"},
            {"distinct_model": "yes"},
            {"surprise": 1},
            ["not", "a", "dict"],
        ]
        for bad in bad_policies:
            with self.subTest(policy=bad):
                with self.assertRaises(ValueError):
                    routing.validate_policy(bad)

    def test_route_raises_on_malformed_policy(self):
        with self.assertRaises(ValueError):
            routing.route(plan(), packet(), {"budgets": {"approved": "yes"}}, [])


class ReservedNameTests(unittest.TestCase):

    def test_generic_command_for_reserved_check_refused(self):
        with self.assertRaises(ValueError):
            runners._refuse_reserved_commands(
                {"commands": {"v5-challenge": ["generic-tool"]}})

    def test_generic_commands_otherwise_allowed(self):
        runners._refuse_reserved_commands({"commands": {"lint": ["tool"]}})
        runners._refuse_reserved_commands({})


if __name__ == "__main__":
    unittest.main()
