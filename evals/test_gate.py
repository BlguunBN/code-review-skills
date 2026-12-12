import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


GATE = Path(__file__).resolve().parents[1] / "skills/code-quality-gate/scripts/verify-report.py"


class GateTests(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        self.root = Path(sandbox.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q", "--initial-branch=main")
        self.git("config", "user.name", "Spec Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.autocrlf", "false")
        self.git("config", "core.hooksPath", str(self.root / "empty-hooks"))
        self.write("README.md", "# Baseline\n")
        self.git("add", "README.md")
        self.git("commit", "-qm", "Baseline")
        self.base = self.git("rev-parse", "HEAD").strip()
        self.report_path = self.root / "report.json"
        self.profile = self.root / "policy.json"
        self.registry = self.root / "registry.json"

    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.repo, *args], text=True, stderr=subprocess.PIPE)

    def write(self, relative, data):
        target = self.repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data, encoding="utf-8", newline="\n")

    def run_gate(self, command, *args):
        return subprocess.run([sys.executable, GATE, command, "--repo", self.repo, *args], text=True, capture_output=True)

    def plan(self, *args):
        result = self.run_gate("plan", *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def report(self, plan, *, verdict="PASS", independent=False, checks=()):
        sid = plan["snapshot_id"]
        evidence = {"snapshot_id": sid, "evidence": "Fixture run reference", "status": "PASS"}
        reviews = [{**evidence, "reviewer": "author", "role": "primary"}]
        if independent:
            reviews.append({**evidence, "reviewer": "reviewer", "role": "independent"})
        return {"version": 1, "snapshot_id": sid, "plan_id": plan["plan_id"], "verdict": verdict,
                "checks": [{**evidence, "id": c} for c in checks], "reviews": reviews, "findings": [],
                "coverage": [{"path": p, "status": "reviewed", "evidence": "Fixture diff"} for p in plan["paths"]]}

    def verify(self, report, *args, command="verify"):
        self.report_path.write_text(json.dumps(report), encoding="utf-8")
        return self.run_gate(command, self.report_path, *args)

    def finding(self, severity="high", state="confirmed", blocking=False):
        fields = {"rule": "access-rule", "path": "auth/policy.ts", "symbol": "canRead"}
        identifier = subprocess.check_output([sys.executable, GATE, "fingerprint", *fields.values()], text=True).strip()
        return {**fields, "fingerprint": identifier, "line": 3, "title": "Review fixture", "impact": "Policy mismatch",
                "evidence": "Pinned source review", "remediation": "Reuse the policy check", "severity": severity,
                "state": state, "blocking": blocking}

    def test_committed_pin_ignores_dirty_collections_and_ref_movement_invalidates(self):
        self.write("README.md", "# Candidate\n")
        self.git("commit", "-qam", "Update docs")
        self.write("auth/policy.ts", "untracked context\n")
        args = ("--scope", "committed", "--base", self.base)
        plan = self.plan(*args)
        self.assertEqual(plan["paths"], ["README.md"])
        self.assertEqual(plan["risk"], "low")
        self.assertEqual(self.verify(self.report(plan), *args).returncode, 0)
        self.git("commit", "--allow-empty", "-qm", "Move head")
        stale = self.verify(self.report(plan), *args)
        self.assertEqual(stale.returncode, 2)
        self.assertIn("snapshot changed", stale.stderr)

    def test_staged_and_working_content_are_distinct(self):
        self.write("README.md", "staged\n")
        self.git("add", "README.md")
        staged = self.plan("--scope", "staged")
        self.write("README.md", "unstaged\n")
        self.write("private notes.md", "new\n")
        self.assertEqual(self.plan("--scope", "staged"), staged)
        working = self.plan()
        self.assertEqual(set(working["paths"]), {"README.md", "private notes.md"})
        self.assertNotEqual(staged["snapshot_id"], working["snapshot_id"])
        self.write("private notes.md", "updated\n")
        self.assertIn("snapshot changed", self.verify(self.report(working)).stderr)
        self.assertEqual(self.verify(self.report(staged), "--scope", "staged").returncode, 0)

    def test_committed_plans_ignore_local_replacement_objects(self):
        self.write("README.md", "candidate\n")
        self.git("commit", "-qam", "Candidate")
        head = self.git("rev-parse", "HEAD").strip()
        args = ("--scope", "committed", "--base", self.base, "--candidate", head)
        original = self.plan(*args)
        self.write("README.md", "replacement\n")
        self.git("add", "README.md")
        tree = self.git("write-tree").strip()
        replacement = self.git("commit-tree", tree, "-p", self.base, "-m", "Replacement").strip()
        self.git("replace", head, replacement)
        self.assertEqual(self.git("show", f"{head}:README.md"), "replacement\n")
        self.assertEqual(self.plan(*args), original)

    def test_ignored_registry_and_report_do_not_move_snapshot(self):
        self.write(".gitignore", "review*.json\n")
        original = self.plan()
        self.write("review-report.json", "{}\n")
        self.assertEqual(original, self.plan())

    def test_working_captures_deleted_paths_and_rejects_hidden_tracked_paths(self):
        (self.repo / "README.md").unlink()
        self.assertEqual(self.plan()["paths"], ["README.md"])
        self.git("update-index", "--assume-unchanged", "README.md")
        output = self.run_gate("plan")
        self.assertEqual(output.returncode, 2)
        self.assertIn("assume-unchanged", output.stderr)

    def test_staged_capture_rejects_concurrent_same_path_index_changes(self):
        self.write("README.md", "staged\n")
        self.git("add", "README.md")
        spec = importlib.util.spec_from_file_location("verify_gate", GATE)
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        git = gate.git

        def changed_diff(root, *args):
            if args[0] == "diff" and "--cached" in args:
                self.write("README.md", "different staged bytes\n")
                self.git("add", "README.md")
            return git(root, *args)

        with patch.object(gate, "git", side_effect=changed_diff):
            with self.assertRaisesRegex(ValueError, "index changed during capture"):
                gate.snapshot(SimpleNamespace(repo=self.repo, scope="staged", candidate="HEAD", base=None))

    def test_submodule_path_is_visible_even_with_ignore_config(self):
        self.git("config", "diff.ignoreSubmodules", "all")
        self.git("update-index", "--add", "--cacheinfo", f"160000,{self.base},vendor")
        self.assertEqual(self.plan("--scope", "staged")["paths"], ["vendor"])
        self.git("commit", "-qm", "Add submodule fixture")
        self.assertEqual(self.plan("--scope", "committed", "--base", self.base)["paths"], ["vendor"])

    def test_high_risk_routing_includes_repository_root(self):
        for path in ("tenant.ts", "student-record.ts"):
            self.write(path, "fixture\n")
        plan = self.plan()
        self.assertEqual(plan["surfaces"], ["private-data", "tenant"])
        self.assertTrue(plan["require_independent"])

    def test_policy_routes_and_required_checks(self):
        self.write("functions/private/list.ts", "fixture\n")
        self.profile.write_text(json.dumps({"version": 1, "required_checks": ["lint"],
                                           "high_risk_paths": ["functions/private/**"],
                                           "surfaces": {"tenant": ["functions/private/**"]},
                                           "surface_checks": {"tenant": ["auth-tests"]}}))
        args = ("--profile", self.profile)
        plan = self.plan(*args)
        self.assertEqual(plan["risk"], "high")
        self.assertEqual(plan["required_checks"], ["auth-tests", "lint"])
        self.assertIn("authorization-tests", plan["suggested_checks"])
        report = self.report(plan, independent=True, checks=["auth-tests", "lint"])
        self.assertEqual(self.verify(report, *args).returncode, 0)
        report["checks"][0]["status"] = "NOT_REQUIRED"
        report["verdict"] = "INCOMPLETE"
        self.assertEqual(self.verify(report, *args).returncode, 1)
        report["checks"][0]["status"] = "FAIL"
        report["verdict"] = "FAIL"
        self.assertEqual(self.verify(report, *args).returncode, 1)
        self.profile.write_text('{"version":1}')
        self.assertIn("policy or routing changed", self.verify(report, *args).stderr)

    def test_high_risk_requires_independence_and_distinct_identity(self):
        self.write("supabase/migrations/new.sql", "-- review fixture\n")
        plan = self.plan()
        self.assertTrue(plan["require_independent"])
        report = self.report(plan, verdict="INCOMPLETE")
        result = self.verify(report)
        self.assertIn("missing completed independent review", result.stdout)
        self.assertEqual(result.returncode, 1)
        report = self.report(plan, independent=True)
        report["reviews"][1]["reviewer"] = " Author "
        self.assertIn("identities must be distinct", self.verify(report).stderr)

    def test_reject_self_declared_pass_and_stale_per_check_evidence(self):
        self.write("README.md", "new\n")
        plan = self.plan()
        report = self.report(plan)
        report["coverage"][0]["status"] = "omitted"
        self.assertIn("disagrees with INCOMPLETE", self.verify(report).stderr)
        report = self.report(plan, checks=["optional"])
        report["checks"][0]["snapshot_id"] = "0" * 64
        self.assertIn("stale evidence", self.verify(report).stderr)

    def test_registry_carry_forward_and_explicit_resolution(self):
        self.write("README.md", "candidate\n")
        self.profile.write_text('{"version":1,"require_registry":true}')
        args = ("--profile", self.profile)
        plan = self.plan(*args)
        issue = self.finding()
        self.registry.write_text(json.dumps({"version": 1, "findings": [issue]}))
        report = self.report(plan, verdict="INCOMPLETE")
        self.assertIn("trusted finding registry", self.verify(report, *args).stderr)
        args = (*args, "--registry", self.registry)
        self.assertIn("open registry finding omitted", self.verify(report, *args).stdout)
        report["findings"] = [{**issue, "severity": "low", "state": "unverified", "line": 10}]
        self.assertIn("unverified blocking finding", self.verify(report, *args).stdout)
        saved = self.verify(report, *args, command="registry")
        self.assertTrue(json.loads(saved.stdout)["findings"][0]["blocking"])
        report["findings"][0]["state"] = "resolved"
        report["verdict"] = "PASS"
        self.assertEqual(self.verify(report, *args).returncode, 0)
        self.registry.write_text(json.dumps({"version": 1, "findings": [{**issue, "state": "resolved"}]}))
        report["findings"][0]["state"] = "confirmed"
        report["findings"][0]["blocking"] = False
        self.assertEqual(self.verify(report, *args).returncode, 0)
        saved = self.verify(report, *args, command="registry")
        self.assertFalse(json.loads(saved.stdout)["findings"][0]["blocking"])

    def test_blocking_finding_overrides_coverage_gap(self):
        self.write("auth/policy.ts", "fixture\n")
        report = self.report(self.plan(), verdict="FAIL")
        report["findings"] = [self.finding()]
        result = self.verify(report)
        self.assertEqual(result.returncode, 1)
        self.assertIn("blocking finding", result.stdout)
        self.assertIn("missing completed independent review", result.stdout)

    def test_schema_rejects_malformed_reports_and_duplicate_keys(self):
        report = self.report(self.plan())
        report["findings"] = [{**self.finding(), "path": "../outside"}]
        self.assertIn("invalid finding", self.verify(report).stderr)
        self.report_path.write_text('{"version":1,"version":1}')
        self.assertIn("duplicate JSON key", self.run_gate("verify", self.report_path).stderr)

    def test_empty_comparison_cannot_make_a_readiness_decision(self):
        plan = self.plan("--scope", "committed", "--base", self.base)
        result = self.verify(self.report(plan, verdict="INCOMPLETE"), "--scope", "committed", "--base", self.base)
        self.assertEqual(result.returncode, 1)
        self.assertIn("no changed paths", result.stdout)


if __name__ == "__main__":
    unittest.main()
