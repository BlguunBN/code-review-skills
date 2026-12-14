import importlib.util
import hashlib
import hmac
import json
import os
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
        self.attestation = self.root / "attestation.json"

    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.repo, *args], text=True, stderr=subprocess.PIPE)

    def write(self, relative, data):
        target = self.repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data, encoding="utf-8", newline="\n")

    def run_gate(self, command, *args, env=None):
        merged = {**os.environ, **(env or {})}
        merged.setdefault("GATE_ATTESTATION_KEY", "fixture-key")
        return subprocess.run([sys.executable, GATE, command, "--repo", self.repo, *args],
                              text=True, capture_output=True, env=merged)

    def plan(self, *args):
        result = self.run_gate("plan", *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def report(self, plan, *, verdict="PASS", independent=False, checks=()):
        sid = plan["snapshot_id"]
        evidence = {"snapshot_id": sid, "evidence": "Fixture run reference", "status": "PASS", "finding_refs": []}
        coverage = [{"path": p, "status": "reviewed", "evidence": "Fixture diff",
                     "boundaries": [b for b, paths in plan["independent_boundaries"].items() if p in paths]} for p in plan["paths"]]
        reviews = [{**evidence, "reviewer": "author", "role": "primary", "coverage": coverage}]
        if independent:
            reviews.append({**evidence, "reviewer": "reviewer", "role": "independent", "coverage": [entry.copy() for entry in coverage]})
        check_records = [{**evidence, "id": c} for c in checks]
        for record in reviews:
            record["execution"] = self.execution(record.get("reviewer"))
        if plan["strict"]:
            for record in check_records:
                record["execution"] = self.execution(record.get("id"))
        return {"version": 2, "snapshot_id": sid, "plan_id": plan["plan_id"], "verdict": verdict,
                "checks": check_records, "reviews": reviews, "findings": []}

    def execution(self, reference, outcome="passed", exit_code=0):
        return {"reference": reference, "tool": "Fixture tool", "tool_version": "1.2.3", "outcome": outcome,
                "exit_code": exit_code, "artifacts": [{"reference": f"{reference}/output", "sha256": "a" * 64}]}

    def strict_args(self, policy=None):
        self.profile.write_text(json.dumps(policy or {"version": 1}), encoding="utf-8")
        return ("--strict", "--profile", self.profile, "--policy-sha256", self.digest(self.profile))

    def digest(self, path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def attest(self, report, *, runs=None, registry=None, hmac_key="fixture-key"):
        self.report_path.write_text(json.dumps(report), encoding="utf-8")
        attestation = {"version": 1, "issuer": "Trusted fixture runner", "plan_id": report["plan_id"],
                       "report_sha256": self.digest(self.report_path), "registry_sha256": self.digest(registry) if registry else None,
                       "verified_runs": runs if runs is not None else [item["execution"]["reference"]
                           for item in (*report["checks"], *report["reviews"]) if "execution" in item]}
        if hmac_key:
            bound = {"plan_id": attestation["plan_id"], "report_sha256": attestation["report_sha256"],
                     "registry_sha256": attestation["registry_sha256"],
                     "verified_runs": sorted(set(attestation["verified_runs"])),
                     "issuer": attestation["issuer"], "version": attestation["version"]}
            encoded = json.dumps(bound, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
            attestation["provenance_hmac"] = hmac.new(hmac_key.encode(), encoded, hashlib.sha256).hexdigest()
        self.attestation.write_text(json.dumps(attestation), encoding="utf-8")
        return ("--attestation", self.attestation, "--attestation-sha256", self.digest(self.attestation))

    def verify(self, report, *args, command="verify", env=None):
        self.report_path.write_text(json.dumps(report), encoding="utf-8")
        return self.run_gate(command, self.report_path, *args, env=env)

    def finding(self, severity="high", state="confirmed", blocking=False, category="quality"):
        fields = {"rule": "access-rule", "path": "auth/policy.ts", "symbol": "canRead"}
        identifier = subprocess.check_output([sys.executable, GATE, "fingerprint", *fields.values()], text=True).strip()
        return {**fields, "fingerprint": identifier, "line": 3, "title": "Review fixture", "impact": "Policy mismatch",
                "evidence": "Pinned source review", "remediation": "Reuse the policy check", "severity": severity,
                "state": state, "blocking": blocking, "category": category}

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

    def test_sensitive_python_symbol_escalates_risk_with_reason(self):
        self.write("util.py", "def verify_session_token(token):\n    return token\n")
        plan = self.plan()
        self.assertEqual(plan["risk"], "high")
        self.assertTrue(plan["require_independent"])
        self.assertTrue(any(reason.startswith("sensitive-symbol:util.py:")
                            for reason in plan["risk_reasons"]), plan["risk_reasons"])

    def test_manifest_change_escalates_risk_with_reason(self):
        self.write("requirements.txt", "requests==2.0\n")
        plan = self.plan()
        self.assertEqual(plan["risk"], "high")
        self.assertIn("manifest-change:requirements.txt", plan["risk_reasons"])

    def test_plain_python_does_not_escalate(self):
        self.write("plain.py", "def add(a, b):\n    return a + b\n")
        plan = self.plan()
        self.assertEqual(plan["risk"], "standard")
        self.assertEqual(plan["risk_reasons"], [])

    def test_high_churn_escalates_risk_with_reason(self):
        for index in range(6):
            self.write("churn_target.py", f"def add{index}(a, b):\n    return a + b\n")
            self.git("add", "churn_target.py")
            self.git("commit", "-qm", f"churn {index}")
        self.write("churn_target.py", "def add_again(a, b):\n    return a + b\n")
        plan = self.plan()
        self.assertIn("high-churn:churn_target.py", plan["risk_reasons"])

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
        report["reviews"][0]["coverage"][0]["status"] = "omitted"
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
        report["findings"] = [{**issue, "state": "refuted"}]
        report["verdict"] = "INCOMPLETE"
        refuted = self.verify(report, *args)
        self.assertEqual(refuted.returncode, 1)
        self.assertIn("open registry finding downgraded", refuted.stdout)
        report["findings"] = [{**issue, "severity": "low", "state": "unverified", "line": 10}]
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

    def test_scope_uses_captured_python_and_pinned_history(self):
        self.write("plain.py", "import subprocess\n")
        self.git("add", "plain.py")
        self.write("plain.py", "x = 1\n")
        self.assertEqual(self.plan("--scope", "staged")["risk"], "high")
        self.assertEqual(self.plan("--scope", "working")["risk"], "standard")
        self.git("commit", "-qm", "Sensitive candidate")
        candidate = self.git("rev-parse", "HEAD").strip()
        args = ("--scope", "committed", "--candidate", candidate, "--base", self.base)
        plan = self.plan(*args)
        self.assertEqual(plan["risk"], "high")
        for i in range(4):
            self.write("plain.py", f"x = {i}\n")
            self.git("commit", "-qam", "Later change")
        self.assertEqual(self.plan(*args), plan)

    def test_strict_requires_pinned_policy_bytes(self):
        self.write("README.md", "candidate\n")
        missing = self.run_gate("plan", "--strict")
        self.assertEqual(missing.returncode, 2)
        self.assertIn("requires --profile and --policy-sha256", missing.stderr)
        args = self.strict_args()
        self.plan(*args)
        self.profile.write_text('{"version":1,"required_checks":["lint"]}')
        self.assertIn("trusted SHA-256 mismatch", self.run_gate("plan", *args).stderr)

    def test_strict_requires_attested_runs_and_exact_report_bytes(self):
        self.write("auth/policy.ts", "fixture\n")
        args = self.strict_args({"version": 1, "required_checks": ["lint"]})
        report = self.report(self.plan(*args), independent=True, checks=["lint"])
        missing = self.verify(report, *args)
        self.assertIn("requires --attestation", missing.stderr)
        incomplete = self.attest(report, runs=["author", "lint"])
        self.assertIn("cover each execution reference", self.verify(report, *args, *incomplete).stderr)
        trust = self.attest(report)
        result = self.verify(report, *args, *trust)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["verification"]["execution_evidence"], "externally-attested")
        report["reviews"][1]["execution"]["artifacts"][0]["sha256"] = "b" * 64
        stale = self.verify(report, *args, *trust)
        self.assertEqual(stale.returncode, 2)
        self.assertIn("does not bind this plan and report", stale.stderr)
        self.attestation.write_text("{}", encoding="utf-8")
        self.assertIn("trusted SHA-256 mismatch", self.verify(report, *args, *trust).stderr)

    def test_consistency_check_never_claims_authenticated_execution(self):
        self.write("README.md", "candidate\n")
        report = self.report(self.plan())
        result = self.verify(report)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["verification"], {"mode": "consistency-only", "execution_evidence": "unauthenticated"})

    def test_independent_review_has_to_cover_applicable_boundaries(self):
        self.write("auth/tenant.ts", "fixture\n")
        self.write("README.md", "candidate\n")
        plan = self.plan()
        self.assertEqual(plan["independent_boundaries"], {"authorization": ["auth/tenant.ts"], "tenant": ["auth/tenant.ts"]})
        report = self.report(plan, independent=True, verdict="INCOMPLETE")
        report["reviews"][1]["coverage"][1]["boundaries"] = ["authorization"]
        result = self.verify(report)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["gaps"], ["missing independent coverage: tenant auth/tenant.ts"])
        report["reviews"].append({**report["reviews"][1], "reviewer": "tenant-reviewer",
                                  "execution": self.execution("tenant-reviewer"),
                                  "coverage": [{"path": "auth/tenant.ts", "status": "reviewed", "boundaries": ["tenant"], "evidence": "Policy fixture"}]})
        report["verdict"] = "PASS"
        self.assertEqual(self.verify(report).returncode, 0)
        report["reviews"][0]["coverage"][0]["status"] = "omitted"
        report["verdict"] = "INCOMPLETE"
        self.assertIn("unreviewed primary path: README.md", self.verify(report).stdout)

    def test_coverage_outside_snapshot_is_rejected(self):
        self.write("README.md", "candidate\n")
        report = self.report(self.plan())
        report["reviews"][0]["coverage"].append(
            {"path": "outside/snapshot.ts", "status": "reviewed",
             "evidence": "claims a file that is not in the plan", "boundaries": []})
        result = self.verify(report)
        self.assertEqual(result.returncode, 2)
        self.assertIn("outside the comparison", result.stderr)

    def test_reviewed_coverage_requires_artifact_bound_execution(self):
        self.write("README.md", "candidate\n")
        report = self.report(self.plan())
        del report["reviews"][0]["execution"]
        result = self.verify(report)
        self.assertEqual(result.returncode, 2)
        self.assertIn("artifact-bound execution", result.stderr)

    def test_optional_failed_execution_is_visible(self):
        self.write("README.md", "candidate\n")
        report = self.report(self.plan(), checks=["optional-scan"])
        record = report["checks"][0]
        record.update(status="FAIL", execution=self.execution("scan/1", "failed", 2))
        result = self.verify(report)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["optional_check_failures"][0]["id"], "optional-scan")
        record["execution"]["exit_code"] = False
        self.assertIn("invalid execution exit code", self.verify(report).stderr)

    def test_optional_scanner_findings_cannot_be_dropped_or_relabelled_nonblocking(self):
        self.write("README.md", "candidate\n")
        report = self.report(self.plan(), checks=["optional-scan"], verdict="FAIL")
        issue = self.finding(severity="medium", category="security")
        record = report["checks"][0]
        record.update(status="FAIL", execution=self.execution("scan/1", "findings", 1), finding_refs=[issue["fingerprint"]])
        absent = self.verify(report)
        self.assertIn("references a missing finding", absent.stderr)
        report["findings"] = [issue]
        result = self.verify(report)
        self.assertEqual(result.returncode, 1)
        self.assertIn("blocking finding", result.stdout)
        issue["state"] = "unverified"
        report["verdict"] = "INCOMPLETE"
        self.assertIn("unverified blocking finding", self.verify(report).stdout)

    def required_scanner_report(self, issue, verdict):
        self.write("README.md", "candidate\n")
        self.profile.write_text(json.dumps({"version": 1, "required_checks": ["secret-scan"]}), encoding="utf-8")
        plan = self.plan("--profile", self.profile)
        report = self.report(plan, checks=["secret-scan"], verdict=verdict)
        record = report["checks"][0]
        record.update(status="PASS", execution=self.execution("scan/1", "findings", 1), finding_refs=[issue["fingerprint"]])
        report["findings"] = [issue]
        return report

    def test_required_scanner_pass_with_refuted_findings(self):
        issue = self.finding(severity="high", state="refuted", blocking=True, category="security")
        report = self.required_scanner_report(issue, "PASS")
        result = self.verify(report, "--profile", self.profile)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["verdict"], "PASS")

    def test_required_scanner_pass_cannot_hide_confirmed_blocking_finding(self):
        issue = self.finding(severity="high", state="confirmed", blocking=True, category="security")
        report = self.required_scanner_report(issue, "FAIL")
        result = self.verify(report, "--profile", self.profile)
        self.assertEqual(result.returncode, 1)
        self.assertIn("blocking finding", result.stdout)

    def test_required_scanner_pass_with_unverified_blocking_finding_is_incomplete(self):
        issue = self.finding(severity="high", state="unverified", blocking=True, category="security")
        report = self.required_scanner_report(issue, "INCOMPLETE")
        result = self.verify(report, "--profile", self.profile)
        self.assertEqual(result.returncode, 1)
        self.assertIn("unverified blocking finding", result.stdout)

    def test_strict_registry_must_match_the_attested_input(self):
        self.write("README.md", "candidate\n")
        self.registry.write_text('{"version":1,"findings":[]}', encoding="utf-8")
        args = (*self.strict_args({"version": 1, "require_registry": True}), "--registry", self.registry)
        report = self.report(self.plan(*args[:-2]))
        self.assertIn("requires --registry-sha256", self.verify(report, *args).stderr)
        trust = self.attest(report, registry=self.registry)
        result = self.verify(report, *args, "--registry-sha256", self.digest(self.registry), *trust)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.registry.write_text('{"findings":[],"version":1}', encoding="utf-8")
        result = self.verify(report, *args, "--registry-sha256", self.digest(self.registry), *trust)
        self.assertIn("attestation does not bind this finding registry", result.stderr)

    def test_example_report_verifies_against_live_plan_and_attestation(self):
        self.write("auth/report.py", "fixture\n")
        args = self.strict_args({"version": 1, "required_checks": ["authorization-tests"]})
        plan = self.plan(*args)
        example = GATE.parent.parent / "references/examples/review-report.json"
        report = json.loads(example.read_text(encoding="utf-8"))
        report.update(plan_id=plan["plan_id"], snapshot_id=plan["snapshot_id"])
        for record in (*report["checks"], *report["reviews"]):
            record["snapshot_id"] = plan["snapshot_id"]
        trust = self.attest(report)
        result = self.verify(report, *args, *trust)
        self.assertEqual(result.returncode, 0, result.stderr)
        report["reviews"][1]["execution"]["reference"] = report["reviews"][0]["execution"]["reference"]
        self.assertIn("execution references must be distinct", self.verify(report, *args, *self.attest(report)).stderr)


    def test_finding_occurrences_are_validated(self):
        self.write("README.md", "# Candidate\n")
        plan = self.plan()
        report = self.report(plan)
        finding = self.finding(state="refuted", category="security")
        finding["occurrences"] = [{"line": 3, "source": "gitleaks"}, {"line": 9, "source": "gitleaks"}]
        report["findings"] = [finding]
        self.assertEqual(self.verify(report).returncode, 0)
        finding["occurrences"] = [{"line": 3, "source": "gitleaks"}, {"line": 3, "source": "gitleaks"}]
        result = self.verify(report)
        self.assertEqual(result.returncode, 2)
        self.assertIn("occurrence", result.stderr)

    def test_strict_attestation_provenance_hmac(self):
        self.write("README.md", "# Candidate\n")
        args = self.strict_args()
        report = self.report(self.plan(*args))
        trust = self.attest(report, hmac_key="fixture-key")
        env = {"GATE_ATTESTATION_KEY": "fixture-key"}
        result = self.verify(report, *args, *trust, "--require-attestation-hmac", env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.verify(report, *args, *trust, "--require-attestation-hmac",
                             env={"GATE_ATTESTATION_KEY": "wrong-key"})
        self.assertEqual(result.returncode, 2)

    def test_strict_attestation_without_hmac_fails(self):
        self.write("README.md", "# Candidate\n")
        args = self.strict_args()
        report = self.report(self.plan(*args))
        trust = self.attest(report, hmac_key="")
        result = self.verify(report, *args, *trust)
        self.assertEqual(result.returncode, 2)
        self.assertIn("requires an attestation provenance HMAC", result.stderr)

    def test_occurrence_confirmed_state_blocks_despite_refuted_finding(self):
        self.write("README.md", "# Candidate\n")
        plan = self.plan()
        report = self.report(plan)
        finding = self.finding(state="refuted", category="security")
        finding["occurrences"] = [{"line": 3, "source": "fixture", "state": "confirmed"}]
        report["findings"] = [finding]
        report["verdict"] = "FAIL"
        result = self.verify(report)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("blocking finding", result.stdout)

    def test_coverage_incomplete_status_gaps(self):
        self.write("auth/policy.ts", "export const canRead = true\n")
        plan = self.plan()
        report = self.report(plan, independent=True)
        review = next(r for r in report["reviews"] if r["role"] == "independent")
        self.assertTrue(review["coverage"])
        review["coverage"][0] = {"path": review["coverage"][0]["path"], "status": "incomplete",
                                 "evidence": "", "boundaries": [],
                                 "incomplete_boundaries": ["authorization"]}
        report["verdict"] = "INCOMPLETE"
        result = self.verify(report)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("missing independent coverage", result.stdout)


if __name__ == "__main__":
    unittest.main()
