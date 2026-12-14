import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
REVIEW = ROOT / "skills/code-quality-gate/scripts/review.py"
ATTEST = ROOT / "skills/code-quality-gate/scripts/attest-report.py"

FAKE_GITLEAKS = """
import json, os, sys
args = sys.argv[1:]
if "--version" in args:
    print(os.environ.get("FAKE_GITLEAKS_VERSION", "gitleaks 8.28.0")); raise SystemExit(0)
argv_log = os.environ.get("FAKE_GITLEAKS_ARGV")
if argv_log:
    open(argv_log, "a").write(" ".join(args) + "\\n")
counter = os.environ.get("FAKE_COUNTER")
if counter:
    open(counter, "a").write("gitleaks\\n")
out = args[args.index("--report-path") + 1]
if os.environ.get("FAKE_GITLEAKS_MODE") == "badjson":
    open(out, "w").write("not json"); raise SystemExit(2)
if os.environ.get("FAKE_GITLEAKS_MODE") == "clean":
    json.dump([], open(out, "w")); raise SystemExit(0)
if os.environ.get("FAKE_GITLEAKS_MODE") == "mutate":
    open("pwned.txt", "w").write("mutated")
    json.dump([], open(out, "w")); raise SystemExit(0)
data = [
    {"RuleID": "fake-secret", "File": "config/secret.txt", "StartLine": 3, "Description": "Fake secret"},
    {"RuleID": "fake-secret", "File": "config/secret.txt", "StartLine": 9, "Description": "Fake secret"},
]
json.dump(data, open(out, "w"))
raise SystemExit(1)
"""

FAKE_OSV = """
import json, os, sys
args = sys.argv[1:]
if "--version" in args:
    print("osv-scanner 2.7.1"); raise SystemExit(0)
out = args[args.index("--output-file") + 1]
vulns = []
if os.environ.get("FAKE_OSV_MODE") == "vuln":
    vulns = [{"id": "CVE-FAKE-1", "summary": "Fake vuln", "database_specific": {"severity": "HIGH"}}]
data = {"results": [{"source": {"path": "requirements.txt"}, "packages": [
    {"package": {"name": "requests", "version": "2.0"}, "vulnerabilities": vulns}]}]}
json.dump(data, open(out, "w"))
raise SystemExit(0)
"""

FAKE_OPENQODEX = """
import json, os, sys
args = sys.argv[1:]
if "--version" in args:
    print("openqodex 0.29.0"); raise SystemExit(0)
counter = os.environ.get("FAKE_COUNTER")
if counter:
    open(counter, "a").write("openqodex\\n")
out = args[args.index("--output") + 1]
payload = {"findings": []}
mode = os.environ.get("FAKE_OQ_MODE")
if mode in ("coverage", "mutate", "records_omitted", "records_reviewed"):
    payload["coverage_paths"] = ["auth/policy.ts"]
if mode == "mutate":
    open("pwned-oq.txt", "w").write("mutated")
if mode == "records_omitted":
    payload["coverage_records"] = [
        {"path": "auth/policy.ts", "boundary": "authorization", "status": "omitted"}]
if mode == "records_reviewed":
    payload["coverage_records"] = [
        {"path": "auth/policy.ts", "boundary": "authorization", "status": "reviewed"}]
if mode == "partial":
    payload = {"status": "incomplete", "findings": [
        {"rule": "partial-rule", "path": "auth/policy.ts", "title": "Partial finding", "severity": "high"}]}
json.dump(payload, open(out, "w"))
raise SystemExit(0)
"""

FAKE_SUPABASE = """
import os, sys
args = sys.argv[1:]
if "--version" in args:
    print("supabase 2.7.0"); raise SystemExit(0)
log = os.environ.get("FAKE_SUPABASE_ARGV")
if log:
    open(log, "a").write(" ".join(args) + "\\n")
raise SystemExit(0)
"""

FAKE_DEEPSEC = """
import json, os, sys
counter = os.environ.get("FAKE_COUNTER")
if counter:
    open(counter, "a").write("deepsec\\n")
out = sys.argv[sys.argv.index("{out}") + 1] if "{out}" in sys.argv else sys.argv[-1]
json.dump({"findings": []}, open(out, "w"))
"""


class ReviewCliTests(unittest.TestCase):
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
        (self.repo / "README.md").write_text("# Baseline\n", encoding="utf-8", newline="\n")
        self.git("add", "README.md")
        self.git("commit", "-qm", "Baseline")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name, source in (("gitleaks", FAKE_GITLEAKS), ("osv-scanner", FAKE_OSV), ("openqodex", FAKE_OPENQODEX)):
            (self.bin / f"fake_{name}.py").write_text(source, encoding="utf-8")
        (self.bin / "fake_deepsec.py").write_text(FAKE_DEEPSEC, encoding="utf-8")
        (self.bin / "fake_supabase.py").write_text(FAKE_SUPABASE, encoding="utf-8")
        self.counter = self.root / "counter.txt"
        self.run_dir = self.root / "run"
        self.policy = self.root / "policy.json"
        self.policy.write_text(json.dumps({"version": 1, "required_checks": ["secret-scan", "dependency-scan"]}),
                               encoding="utf-8")
        self.env = dict(os.environ)
        self.env["FAKE_COUNTER"] = str(self.counter)
        self.env["GATE_ATTESTATION_KEY"] = "fixture-key"

    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.repo, *args], text=True, stderr=subprocess.PIPE)

    def write(self, relative, data):
        target = self.repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(data, encoding="utf-8", newline="\n")

    def config(self, **extra):
        config = {"executables": {
            "gitleaks": [sys.executable, str(self.bin / "fake_gitleaks.py")],
            "osv-scanner": [sys.executable, str(self.bin / "fake_osv-scanner.py")],
            "openqodex": [sys.executable, str(self.bin / "fake_openqodex.py")],
        }, "providers": {"openqodex": {"enabled": True}}}
        config.update(extra)
        config["input_sha256"] = {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                                  for path in self.bin.glob("*.py")}
        path = self.root / "review-config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        return path

    def cli(self, *args, env=None):
        return subprocess.run([sys.executable, REVIEW, *args], text=True, capture_output=True,
                              env=env or self.env, cwd=self.repo)

    def run_cli(self, config=None, strict=False, run_dir=None, env=None):
        config = config or self.config()
        args = ["run", "--repo", self.repo, "--run-dir", run_dir or self.run_dir, "--config", config,
                "--profile", self.policy]
        if env is not None:
            run_env = dict(self.env); run_env.update(env)
            args_env = run_env
        else:
            args_env = None
        if strict:
            args += ["--config-sha256", hashlib.sha256(config.read_bytes()).hexdigest(),
                     "--strict", "--policy-sha256", hashlib.sha256(self.policy.read_bytes()).hexdigest()]
        return self.cli(*args, env=args_env)

    def report(self):
        return json.loads((self.run_dir / "report.json").read_text(encoding="utf-8"))

    def plan(self):
        return json.loads((self.run_dir / "plan.json").read_text(encoding="utf-8"))

    def ingest_payload(self, **extra):
        plan = self.plan()
        payload = {"snapshot_id": plan["snapshot_id"], "plan_id": plan["plan_id"],
                   "evidence": "fixture review", "coverage_paths": plan["paths"]}
        payload.update(extra)
        return payload

    def counter_lines(self):
        return self.counter.read_text(encoding="utf-8").splitlines() if self.counter.exists() else []

    def test_run_normalizes_dedupes_and_leaves_unverified_blocking_incomplete(self):
        self.write("README.md", "candidate\n")
        result = self.run_cli()
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["verdict"], "INCOMPLETE")
        self.assertEqual(summary["steps"]["secret-scan"]["raw_findings"], 2)
        self.assertEqual(summary["steps"]["secret-scan"]["merged_duplicates"], 1)
        report = self.report()
        self.assertEqual(len(report["findings"]), 1)
        secret = next(check for check in report["checks"] if check["id"] == "secret-scan")
        self.assertEqual(secret["execution"]["outcome"], "findings")
        self.assertEqual(secret["execution"]["exit_code"], 1)
        self.assertEqual(report["findings"][0]["state"], "unverified")
        self.assertEqual({(o["line"], o["source"]) for o in report["findings"][0]["occurrences"]},
                         {(3, "gitleaks"), (9, "gitleaks")})
        self.assertTrue(all(o.get("id") and o.get("native_id") for o in report["findings"][0]["occurrences"]))

    def test_triage_refuted_and_ingested_primary_passes_and_resumes(self):
        self.write("README.md", "candidate\n")
        self.run_cli()
        fp = self.report()["findings"][0]["fingerprint"]
        triaged = self.cli("triage", "--run-dir", self.run_dir, "--fingerprint", fp,
                           "--state", "refuted", "--reason", "fixture credential")
        self.assertEqual(triaged.returncode, 1, triaged.stderr)
        ingest = self.root / "primary.json"
        artifact = self.run_dir / "raw" / "primary.json"
        artifact.write_text('{"findings": []}\n', encoding="utf-8", newline="\n")
        ingest.write_text(json.dumps(self.ingest_payload(
            evidence="host fixture review",
            execution={"reference": "primary/run-1", "tool": "host", "tool_version": "fixture",
                       "outcome": "passed", "exit_code": 0,
                       "artifacts": [{"reference": "raw/primary.json",
                                      "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}]})),
            encoding="utf-8")
        passed = self.cli("ingest-review", "--run-dir", self.run_dir, "--file", ingest,
                          "--reviewer", "host", "--role", "primary")
        self.assertEqual(passed.returncode, 0, passed.stderr)
        self.assertEqual(json.loads(passed.stdout)["verdict"], "PASS")
        calls = self.counter_lines()
        again = self.run_cli()
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(self.counter_lines(), calls)
        verify = self.cli("verify", "--repo", self.repo, "--run-dir", self.run_dir, "--profile", self.policy)
        self.assertEqual(verify.returncode, 0, verify.stderr)

    def test_strict_attestation_roundtrip_and_artifact_tamper_detection(self):
        self.write("README.md", "candidate\n")
        self.run_cli(strict=True)
        fp = self.report()["findings"][0]["fingerprint"]
        self.cli("triage", "--run-dir", self.run_dir, "--fingerprint", fp,
                 "--state", "refuted", "--reason", "fixture credential")
        artifact = self.run_dir / "raw" / "primary.json"
        artifact.write_text('{"findings": []}\n', encoding="utf-8", newline="\n")
        ingest = self.root / "primary.json"
        ingest.write_text(json.dumps(self.ingest_payload(
            evidence="external fixture primary",
            execution={"reference": "primary/run-1", "tool": "fixture-primary", "tool_version": "1",
                       "outcome": "passed", "exit_code": 0,
                       "artifacts": [{"reference": "raw/primary.json",
                                      "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}]}),
            ), encoding="utf-8")
        passed = self.cli("ingest-review", "--run-dir", self.run_dir, "--file", ingest,
                          "--reviewer", "host", "--role", "primary")
        self.assertEqual(passed.returncode, 0, passed.stderr)
        attestation = self.root / "attestation.json"
        attest_args = [sys.executable, ATTEST, str(self.run_dir / "report.json"),
                       "--run-dir", self.run_dir, "--repo", self.repo,
                       "--issuer", "Fixture operator", "--output", attestation]
        refused = subprocess.run(attest_args + ["--accept-state", fp], text=True, capture_output=True, env=self.env)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("unvalidated", refused.stderr)
        attest = subprocess.run(attest_args + ["--accept-unvalidated", "primary/run-1", "--accept-state", fp],
                                text=True, capture_output=True, env=self.env)
        self.assertEqual(attest.returncode, 0, attest.stderr)
        verify = self.cli("verify", "--repo", self.repo, "--run-dir", self.run_dir, "--profile", self.policy,
                          "--strict", "--policy-sha256", hashlib.sha256(self.policy.read_bytes()).hexdigest(),
                          "--attestation", attestation,
                          "--attestation-sha256", hashlib.sha256(attestation.read_bytes()).hexdigest())
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertEqual(json.loads(verify.stdout)["verification"]["execution_evidence"], "externally-attested")
        (self.run_dir / "raw" / "secret-scan.json").write_text("[]", encoding="utf-8")
        tampered = subprocess.run(attest_args + ["--accept-unvalidated", "primary/run-1", "--accept-state", fp],
                                   text=True, capture_output=True, env=self.env)
        self.assertNotEqual(tampered.returncode, 0)
        self.assertIn("hash mismatch", tampered.stderr)

    def test_missing_mandatory_tool_and_unconfigured_check_are_incomplete(self):
        self.policy.write_text(json.dumps({"version": 1, "required_checks": ["secret-scan", "lint"]}), encoding="utf-8")
        config = self.config()
        data = json.loads(config.read_text(encoding="utf-8"))
        data["executables"]["gitleaks"] = "definitely-missing-openqodex-fixture-binary"
        config.write_text(json.dumps(data), encoding="utf-8")
        self.write("README.md", "candidate\n")
        result = self.run_cli(config=config)
        self.assertEqual(result.returncode, 1)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["steps"]["secret-scan"]["outcome"], "error")
        self.assertEqual(summary["steps"]["lint"]["outcome"], "error")
        self.assertTrue(any("secret-scan" in gap for gap in summary["gaps"]))

    def test_configured_repo_command_runs(self):
        self.policy.write_text(json.dumps({"version": 1, "required_checks": ["lint"]}), encoding="utf-8")
        config = self.config(commands={"lint": [sys.executable, "-c", "print('ok')"]})
        self.write("README.md", "candidate\n")
        result = self.run_cli(config=config)
        self.assertEqual(json.loads(result.stdout)["steps"]["lint"]["outcome"], "passed")

    def test_deepsec_not_run_without_authorization(self):
        config = self.config(providers={
            "openqodex": {"enabled": False},
            "deepsec": {"enabled": True,
                        "command": [sys.executable, str(self.bin / "fake_deepsec.py"), "{out}"]},
        })
        self.write("README.md", "candidate\n")
        result = self.run_cli(config=config)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("deepsec", self.counter_lines())
        summary = json.loads(result.stdout)
        self.assertEqual(summary["steps"]["review:deepsec"]["outcome"], "error")
        self.assertIn("deepsec", summary["steps"]["review:deepsec"]["note"])

    def test_openqodex_independent_review_on_high_risk_change(self):
        self.write("auth/policy.ts", "export const canRead = true\n")
        result = self.run_cli()
        self.assertIn(result.returncode, (0, 1), result.stderr)
        self.assertIn("openqodex", self.counter_lines())
        reviewers = [review["reviewer"] for review in self.report()["reviews"]]
        self.assertIn("openqodex", reviewers)

    def test_handoff_briefs_are_written_without_upstream_content(self):
        self.write("README.md", "candidate\n")
        self.run_cli()
        for kind in ("primary", "tob", "deepsec"):
            result = self.cli("handoff", "--run-dir", self.run_dir, "--kind", kind)
            self.assertEqual(result.returncode, 0, result.stderr)
            text = Path(result.stdout.strip()).read_text(encoding="utf-8")
            self.assertIn(self.report()["plan_id"], text)
        tob = (self.run_dir / "handoff-tob.md").read_text(encoding="utf-8")
        self.assertIn("differential-review", tob)
        self.assertNotIn("TODO", tob)


    def test_ingest_with_wrong_snapshot_or_plan_id_is_rejected(self):
        self.write("README.md", "candidate\n")
        self.run_cli()
        for field in ("snapshot_id", "plan_id"):
            payload = self.ingest_payload(**{field: "bogus"})
            ingest = self.root / f"bad-{field}.json"
            ingest.write_text(json.dumps(payload), encoding="utf-8")
            result = self.cli("ingest-review", "--run-dir", self.run_dir, "--file", ingest,
                              "--reviewer", "host", "--role", "primary")
            self.assertNotEqual(result.returncode, 0, field)

    def test_partial_coverage_primary_review_is_incomplete(self):
        self.write("README.md", "candidate\n")
        self.run_cli(env={"FAKE_GITLEAKS_MODE": "clean"})
        ingest = self.root / "partial.json"
        ingest.write_text(json.dumps(self.ingest_payload(coverage_paths=[])), encoding="utf-8")
        result = self.cli("ingest-review", "--run-dir", self.run_dir, "--file", ingest,
                          "--reviewer", "host", "--role", "primary")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["verdict"], "INCOMPLETE")
        primary = [review for review in self.report()["reviews"] if review["role"] == "primary"]
        self.assertTrue(primary)
        self.assertTrue(all(review["status"] == "INCOMPLETE" for review in primary))

    def test_strict_rejects_candidate_scanner_inputs_before_probe(self):
        self.write("rules.yml", "rules: []\n")
        result = self.run_cli(self.config(semgrep={"config": "rules.yml"}), strict=True)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("operator file", result.stderr)
        self.assertFalse(self.counter_lines())

    def test_assemble_rejects_stale_manifest_and_modified_evidence(self):
        self.write("plain.py", "x = 1\n")
        self.run_cli()
        path = self.run_dir / "state.json"
        state = json.loads(path.read_text())
        original = path.read_bytes()
        state["steps"]["review:stale"] = state["steps"]["review:openqodex"]
        path.write_text(json.dumps(state))
        self.assertEqual(self.cli("assemble", "--run-dir", self.run_dir).returncode, 2)
        path.write_bytes(original)
        (self.run_dir / "raw" / "secret-scan.json").write_text("[]")
        result = self.cli("assemble", "--run-dir", self.run_dir)
        self.assertEqual(result.returncode, 2)
        self.assertIn("artifact changed", result.stderr)

    def test_revoked_deepsec_authorization_discards_old_execution(self):
        self.write("README.md", "candidate\n")
        config = self.config(providers={"deepsec": {"enabled": True, "command": [
            sys.executable, str(self.bin / "fake_deepsec.py"), "{out}"]}})
        result = self.cli("run", "--repo", self.repo, "--run-dir", self.run_dir, "--config", config,
                          "--profile", self.policy, "--authorize-deepsec")
        self.assertIn(result.returncode, (0, 1), result.stderr)
        self.assertIn("deepsec", self.counter_lines())
        result = self.run_cli(config)
        self.assertEqual(result.returncode, 1, result.stderr)
        step = json.loads(result.stdout)["steps"]["review:deepsec"]
        self.assertEqual(step["outcome"], "error")
        self.assertEqual(self.counter_lines().count("deepsec"), 1)

    def test_changed_scanner_script_invalidates_resume(self):
        self.write("README.md", "candidate\n")
        config = self.config()
        self.run_cli(config)
        script = self.bin / "fake_gitleaks.py"
        script.write_text(FAKE_GITLEAKS + "\n# new implementation\n")
        result = self.run_cli(config)
        self.assertIn(result.returncode, (0, 1), result.stderr)
        self.assertEqual(self.counter_lines().count("gitleaks"), 2)
        self.assertIn("reused completed step dependency-scan", json.loads(result.stdout)["notes"])

    def test_removed_provider_cannot_contribute_on_resume(self):
        self.write("plain.py", "x = 1\n")
        self.run_cli()
        self.assertIn("openqodex", [r["reviewer"] for r in self.report()["reviews"]])
        result = self.run_cli(self.config(providers={"openqodex": {"enabled": False}}))
        self.assertIn(result.returncode, (0, 1), result.stderr)
        self.assertNotIn("openqodex", [r["reviewer"] for r in self.report()["reviews"]])
        state = json.loads((self.run_dir / "state.json").read_text())
        self.assertNotIn("review:openqodex", state["steps"])

    def test_error_outcome_step_is_retried_not_reused(self):
        self.write("README.md", "candidate\n")
        self.run_cli(env={"FAKE_GITLEAKS_MODE": "badjson"})
        self.run_cli(env={"FAKE_GITLEAKS_MODE": "badjson"})
        self.assertEqual(self.counter_lines().count("gitleaks"), 2)

    def test_openqodex_review_with_evidence_coverage_passes(self):
        self.write("auth/policy.ts", "export const canRead = true\n")
        result = self.run_cli(env={"FAKE_OQ_MODE": "coverage", "FAKE_GITLEAKS_MODE": "clean"})
        self.assertIn(result.returncode, (0, 1), result.stderr)
        review = next(r for r in self.report()["reviews"] if r["reviewer"] == "openqodex")
        self.assertEqual(review["status"], "PASS")

    def test_database_check_ids_are_distinct(self):
        self.policy.write_text(json.dumps({
            "version": 1,
            "required_checks": ["database-lint", "database-policy-tests", "database-security-advisor"],
        }), encoding="utf-8")
        config = self.config()
        data = json.loads(config.read_text(encoding="utf-8"))
        data["executables"]["supabase"] = [sys.executable, str(self.bin / "fake_supabase.py")]
        config.write_text(json.dumps(data), encoding="utf-8")
        argv_log = self.root / "supabase-argv.txt"
        self.write("db/schema.sql", "create table t (id int);\n")
        result = self.run_cli(config=config, env={"FAKE_SUPABASE_ARGV": str(argv_log)})
        steps = json.loads(result.stdout)["steps"]
        self.assertEqual(steps["database-lint"]["outcome"], "passed")
        self.assertEqual(steps["database-policy-tests"]["outcome"], "passed")
        self.assertEqual(steps["database-security-advisor"]["outcome"], "error")
        lines = argv_log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(any(line.startswith("db lint") for line in lines), lines)
        self.assertTrue(any(line.startswith("test db") for line in lines), lines)

    def test_parser_schema_validation_rejects_bad_shapes(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("review_findings_under_test", REVIEW.parent / "review_findings.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with self.assertRaises(ValueError):
            module.parse_gitleaks({"not": "a list"}, self.repo)
        with self.assertRaises(ValueError):
            module.parse_zizmor({"not": "a list"}, self.repo)
        with self.assertRaises(ValueError):
            module.parse_semgrep({"results": {}}, self.repo)
        with self.assertRaises(ValueError):
            module.parse_osv([], self.repo)
        with self.assertRaises(ValueError):
            module.generic_findings("text", self.repo, "openqodex")

    def test_workspace_materialization_pins_staged_content(self):
        import importlib.util
        self.write("README.md", "staged content\n")
        self.git("add", "README.md")
        planned = self.cli("plan", "--repo", self.repo, "--run-dir", self.run_dir,
                           "--scope", "staged", "--profile", self.policy)
        self.assertEqual(planned.returncode, 0, planned.stderr)
        plan = self.plan()
        spec = importlib.util.spec_from_file_location("review_workspace_under_test",
                                                      REVIEW.parent / "review_workspace.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        workspace = module.materialize(self.repo, plan, self.run_dir)
        self.write("README.md", "later live mutation\n")
        self.assertEqual((workspace / "README.md").read_text(encoding="utf-8"), "staged content\n")
        self.assertIsNone(module.verify_workspace(self.repo, plan, workspace))

    def test_readme_examples_match_cli(self):
        import re
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        checked = 0
        for line in readme.splitlines():
            if "review.py" not in line:
                continue
            match = re.search(r"review\.py\s+(\S+)", line)
            if not match:
                continue
            subcommand = match.group(1)
            help_result = subprocess.run([sys.executable, REVIEW, subcommand, "--help"],
                                         text=True, capture_output=True)
            self.assertEqual(help_result.returncode, 0, subcommand)
            for flag in re.findall(r"--[a-z][a-z-]*", line):
                self.assertIn(flag, help_result.stdout)
            checked += 1
        self.assertGreaterEqual(checked, 3)


    def attest(self, *extra):
        attestation = self.root / "attestation.json"
        args = [sys.executable, ATTEST, str(self.run_dir / "report.json"),
                "--run-dir", self.run_dir, "--repo", self.repo,
                "--issuer", "Fixture operator", "--output", attestation, *extra]
        return subprocess.run(args, text=True, capture_output=True, env=self.env)

    def republish_final(self):
        # Tests that hand-edit report.json to probe attester checks must
        # refresh the C1 finalization marker first; marker forgery is the
        # documented residual, attester recompute remains the gate.
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "run_guard", ROOT / "skills/code-quality-gate/scripts/run_guard.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.publish_final(self.run_dir)

    def test_attester_rejects_flipped_finding_state_without_accept_state(self):
        self.write("README.md", "candidate\n")
        self.run_cli()
        report_path = self.run_dir / "report.json"
        report = json.loads(report_path.read_text(encoding="utf-8"))
        finding = report["findings"][0]
        finding["state"] = "refuted"
        finding["blocking"] = False
        report_path.write_text(json.dumps(report), encoding="utf-8")
        self.republish_final()
        refused = self.attest()
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("state differs", refused.stderr)
        accepted = self.attest("--accept-state", finding["fingerprint"])
        self.assertEqual(accepted.returncode, 0, accepted.stderr)

    def test_attester_rejects_accept_unvalidated_for_parser_backed_tool(self):
        self.write("README.md", "candidate\n")
        self.run_cli()
        result = self.attest("--accept-unvalidated", "secret-scan/run-1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not apply", result.stderr)

    def test_attester_rejects_empty_accepted_execution(self):
        self.write("README.md", "candidate\n")
        self.run_cli()
        raw = self.run_dir / "raw" / "primary.json"
        raw.write_text("{}\n", encoding="utf-8")
        execution = {"reference": "primary/run-1", "tool": "host", "tool_version": "fixture",
                     "outcome": "passed", "exit_code": 0,
                     "artifacts": [{"reference": "raw/primary.json",
                                    "sha256": hashlib.sha256(raw.read_bytes()).hexdigest()}]}
        payload_path = self.root / "empty-exec.json"
        payload_path.write_text(json.dumps(self.ingest_payload(execution=execution)), encoding="utf-8")
        ingested = self.cli("ingest-review", "--run-dir", self.run_dir, "--file", payload_path,
                            "--reviewer", "host", "--role", "primary")
        self.assertIn(ingested.returncode, (0, 1), ingested.stderr)
        report_path = self.run_dir / "report.json"
        report = json.loads(report_path.read_text(encoding="utf-8"))
        review = next(r for r in report["reviews"] if r["reviewer"] == "host-ingested" or r.get("execution"))
        review["execution"]["artifacts"] = []
        report_path.write_text(json.dumps(report), encoding="utf-8")
        self.republish_final()
        result = self.attest("--accept-unvalidated", "primary/run-1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no artifacts", result.stderr)

    def test_attester_rejects_review_coverage_beyond_artifact_evidence(self):
        self.write("auth/policy.ts", "export const canRead = true\n")
        self.run_cli(env={"FAKE_OQ_MODE": "coverage", "FAKE_GITLEAKS_MODE": "clean"})
        report_path = self.run_dir / "report.json"
        report = json.loads(report_path.read_text(encoding="utf-8"))
        review = next(r for r in report["reviews"] if r["reviewer"] == "openqodex")
        review["coverage"] = [{"path": "db/never-scanned.sql", "boundary": "database"}]
        report_path.write_text(json.dumps(report), encoding="utf-8")
        self.republish_final()
        result = self.attest()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("coverage", result.stderr)

    def test_error_outcome_execution_attests_with_empty_refs(self):
        self.write("README.md", "candidate\n")
        self.run_cli(env={"FAKE_GITLEAKS_MODE": "badjson"})
        result = self.attest()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_ingest_payload_with_findings_does_not_crash(self):
        self.write("README.md", "candidate\n")
        self.run_cli()
        finding = {"rule": "host-rule", "path": "README.md", "symbol": "readme",
                   "line": 1, "title": "Fixture finding", "impact": "Fixture impact.",
                   "evidence": "Fixture evidence.", "remediation": "Fix the fixture.",
                   "severity": "low", "category": "quality"}
        import hashlib
        raw = self.run_dir / "raw" / "primary.json"
        raw.write_text(json.dumps({"findings": []}), encoding="utf-8")
        execution = {"reference": "primary/run-1", "tool": "host", "tool_version": "fixture",
                     "outcome": "findings", "exit_code": 1,
                     "artifacts": [{"reference": "raw/primary.json",
                                    "sha256": hashlib.sha256(raw.read_bytes()).hexdigest()}]}
        ingest = self.root / "with-findings.json"
        ingest.write_text(json.dumps(self.ingest_payload(findings=[finding], execution=execution)), encoding="utf-8")
        result = self.cli("ingest-review", "--run-dir", self.run_dir, "--file", ingest,
                          "--reviewer", "host", "--role", "primary")
        self.assertIn(result.returncode, (0, 1), result.stderr)
        self.assertNotIn("NameError", result.stderr)
        self.assertNotIn("union_occurrences", result.stderr)

    def test_secret_scan_mode_matches_scope(self):
        self.write("README.md", "candidate\n")
        working_log = self.root / "gitleaks-working.txt"
        self.run_cli(env={"FAKE_GITLEAKS_ARGV": str(working_log)})
        lines = working_log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(any(line.startswith("dir ") for line in lines), lines)
        self.git("add", "README.md")
        self.git("commit", "-qm", "Candidate")
        base = self.git("rev-list", "--max-parents=0", "HEAD").strip()
        committed_log = self.root / "gitleaks-committed.txt"
        committed_run = self.root / "run-committed"
        env = dict(self.env)
        env["FAKE_GITLEAKS_ARGV"] = str(committed_log)
        result = self.cli("run", "--repo", self.repo, "--run-dir", committed_run,
                          "--config", self.config(), "--profile", self.policy,
                          "--scope", "committed", "--base", base, env=env)
        self.assertIn(result.returncode, (0, 1), result.stderr)
        lines = committed_log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(any(line.startswith("git ") for line in lines), lines)

    def test_unparseable_tool_version_fails_closed(self):
        self.write("README.md", "candidate\n")
        result = self.run_cli(env={"FAKE_GITLEAKS_VERSION": "banana"})
        summary = json.loads(result.stdout)
        self.assertEqual(summary["steps"]["secret-scan"]["outcome"], "error")

    def test_tampered_state_findings_force_rerun(self):
        self.write("README.md", "candidate\n")
        self.run_cli()
        self.assertEqual(self.counter_lines().count("gitleaks"), 1)
        state_path = self.run_dir / "state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["steps"]["secret-scan"]["findings"] = []
        state_path.write_text(json.dumps(state), encoding="utf-8")
        self.run_cli()
        self.assertEqual(self.counter_lines().count("gitleaks"), 2)

    def test_tampered_state_severity_fails_assemble(self):
        self.write("README.md", "candidate\n")
        self.run_cli()
        self.assertIn(self.cli("assemble", "--run-dir", self.run_dir).returncode, (0, 1))
        state_path = self.run_dir / "state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        findings = state["steps"]["secret-scan"]["findings"]
        self.assertTrue(findings)
        findings[0]["severity"] = "info"
        findings[0]["state"] = "refuted"
        state_path.write_text(json.dumps(state), encoding="utf-8")
        result = self.cli("assemble", "--run-dir", self.run_dir)
        self.assertEqual(result.returncode, 2)
        self.assertIn("manifest", result.stdout + result.stderr)

    def test_strict_opt_equals_script_requires_pin(self):
        evil = self.root / "evil.py"
        evil.write_text("raise SystemExit(0)\n", encoding="utf-8")
        config = self.config(commands={"custom-check": {"argv": [sys.executable, f"--script={evil}"]}})
        result = self.run_cli(config=config, strict=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("input_sha256", result.stdout + result.stderr)
        data = json.loads(config.read_text(encoding="utf-8"))
        data["input_sha256"][str(evil)] = hashlib.sha256(evil.read_bytes()).hexdigest()
        config.write_text(json.dumps(data), encoding="utf-8")
        accepted = self.run_cli(config=config, strict=True)
        self.assertIn(accepted.returncode, (0, 1))
        self.assertNotIn("input_sha256", accepted.stdout + accepted.stderr)

    def test_error_step_is_bound_and_tamper_fails_assemble(self):
        self.write("README.md", "candidate\n")
        self.run_cli(env={"FAKE_GITLEAKS_VERSION": "banana"})
        state_path = self.run_dir / "state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        step = state["steps"]["secret-scan"]
        self.assertEqual(step["outcome"], "error")
        plan = json.loads((self.run_dir / "plan.json").read_text(encoding="utf-8"))
        self.assertEqual(step["plan_id"], plan["plan_id"])
        self.assertTrue(step.get("config_sha256"))
        self.assertTrue(step.get("executable_parts"))
        step["plan_id"] = "bogus-plan"
        state_path.write_text(json.dumps(state), encoding="utf-8")
        self.assertEqual(self.cli("assemble", "--run-dir", self.run_dir).returncode, 2)

    def test_semgrep_config_resolves_inside_workspace(self):
        fake = self.bin / "fake_semgrep.py"
        fake.write_text("""
import json, os, sys
args = sys.argv[1:]
if "--version" in args:
    print("semgrep 1.0.0"); raise SystemExit(0)
log = os.environ.get("FAKE_SEMGREP_ARGV")
if log:
    open(log, "a").write(" ".join(args) + "\\n")
out = args[args.index("--json-output") + 1]
json.dump({"results": []}, open(out, "w"))
raise SystemExit(0)
""", encoding="utf-8")
        self.policy.write_text(json.dumps({"version": 1, "required_checks": ["static-source-analysis"]}),
                               encoding="utf-8")
        config = self.config(semgrep={"config": ".semgrep.yml"})
        data = json.loads(config.read_text(encoding="utf-8"))
        data["executables"]["semgrep"] = [sys.executable, str(fake)]
        config.write_text(json.dumps(data), encoding="utf-8")
        self.write(".semgrep.yml", "rules: []\n")
        argv_log = self.root / "semgrep-argv.txt"
        result = self.run_cli(config=config, env={"FAKE_SEMGREP_ARGV": str(argv_log)})
        self.assertEqual(json.loads(result.stdout)["steps"]["static-source-analysis"]["outcome"], "passed")
        line = argv_log.read_text(encoding="utf-8").strip()
        expected = str(self.run_dir.resolve() / "workspace" / ".semgrep.yml")
        self.assertIn(expected, line)

    def test_findings_module_path_coverage_and_merge_rules(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("review_findings_under_test2",
                                                      REVIEW.parent / "review_findings.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(module.relpath(".github/workflows/ci.yml", self.repo),
                         ".github/workflows/ci.yml")
        escaped = module.relpath("../auth/policy.ts", self.repo)
        self.assertTrue(escaped.startswith("external/"), escaped)
        self.assertNotEqual(escaped, "auth/policy.ts")
        omitted = module.extract_coverage_paths(
            {"coverage": {"auth/policy.ts": {"status": "omitted"}}}, self.repo)
        self.assertEqual(omitted, set())
        covered = module.extract_coverage_paths(
            {"coverage": {"auth/policy.ts": True}}, self.repo)
        self.assertIn("auth/policy.ts", covered)
        findings = module.parse_zizmor([{
            "ident": "template-injection", "desc": "Bad", "severity": "high",
            "locations": [{"path": ".github/workflows/a.yml", "row": 4},
                          {"path": ".github/workflows/b.yml", "row": 9}],
        }], self.repo)
        self.assertEqual(len(findings), 2)
        with self.assertRaises(ValueError):
            module.generic_findings([{"junk": 1}], self.repo, "openqodex")
        current = module.make_finding("r", "auth/policy.ts", "s", 1, "t", "i", "e", "m",
                                      "high", "security", source="fixture")
        incoming = dict(current)
        incoming["state"] = "refuted"
        merged = {}
        module.merge_finding(merged, current)
        module.merge_finding(merged, incoming)
        self.assertEqual(list(merged.values())[0]["state"], "refuted")

    def test_staged_workspace_tamper_fails_verification(self):
        import importlib.util
        self.write("README.md", "staged content\n")
        self.git("add", "README.md")
        planned = self.cli("plan", "--repo", self.repo, "--run-dir", self.run_dir,
                           "--scope", "staged", "--profile", self.policy)
        self.assertEqual(planned.returncode, 0, planned.stderr)
        plan = self.plan()
        spec = importlib.util.spec_from_file_location("review_workspace_under_test2",
                                                      REVIEW.parent / "review_workspace.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        workspace = module.materialize(self.repo, plan, self.run_dir)
        (workspace / "README.md").write_text("tampered after materialize\n", encoding="utf-8", newline="\n")
        with self.assertRaises(ValueError):
            module.verify_workspace(self.repo, plan, workspace)

    def test_source_modifying_scanner_cannot_pass(self):
        self.write("README.md", "candidate\n")
        result = self.run_cli(env={"FAKE_GITLEAKS_MODE": "mutate"})
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("workspace", result.stderr)

    def test_source_modifying_reviewer_runs_in_disposable_copy(self):
        self.write("auth/policy.ts", "export const canRead = true\n")
        result = self.run_cli(env={"FAKE_OQ_MODE": "mutate", "FAKE_GITLEAKS_MODE": "clean"})
        self.assertIn(result.returncode, (0, 1), result.stderr)
        self.assertFalse((self.run_dir / "workspace" / "pwned-oq.txt").exists())
        steps = json.loads(result.stdout)["steps"]
        self.assertIn("review:openqodex", steps)
        self.assertEqual(steps["review:openqodex"]["outcome"], "error")

    def test_omitted_boundary_record_blocks_independent_credit(self):
        self.write("auth/policy.ts", "export const canRead = true\n")
        result = self.run_cli(env={"FAKE_OQ_MODE": "records_omitted", "FAKE_GITLEAKS_MODE": "clean"})
        self.assertEqual(result.returncode, 1, result.stderr)
        report = self.report()
        self.assertEqual(report["verdict"], "INCOMPLETE")
        review = next(r for r in report["reviews"] if r["reviewer"] == "openqodex")
        entry = next(c for c in review["coverage"] if c["path"] == "auth/policy.ts")
        self.assertIn("authorization", entry.get("omitted_boundaries", []))
        self.assertNotIn("authorization", entry["boundaries"])

    def test_reviewed_boundary_records_are_credited(self):
        self.write("auth/policy.ts", "export const canRead = true\n")
        self.run_cli(env={"FAKE_OQ_MODE": "records_reviewed", "FAKE_GITLEAKS_MODE": "clean"})
        review = next(r for r in self.report()["reviews"] if r["reviewer"] == "openqodex")
        entry = next(c for c in review["coverage"] if c["path"] == "auth/policy.ts")
        self.assertIn("authorization", entry["boundaries"])

    def test_occurrence_triage_is_independent(self):
        self.write("README.md", "candidate\n")
        self.run_cli()
        finding = next(f for f in self.report()["findings"] if f["rule"] == "gitleaks:fake-secret")
        result = self.cli("triage", "--run-dir", self.run_dir, "--fingerprint", finding["fingerprint"],
                          "--occurrence", "gitleaks:3", "--state", "refuted",
                          "--reason", "Fixture occurrence refuted.")
        self.assertIn(result.returncode, (0, 1), result.stderr)
        after = next(f for f in self.report()["findings"] if f["fingerprint"] == finding["fingerprint"])
        by_line = {o["line"]: o for o in after["occurrences"]}
        self.assertEqual(by_line[3].get("state"), "refuted")
        self.assertNotEqual(by_line[9].get("state"), "refuted")
        self.assertNotEqual(self.report()["verdict"], "PASS")

    def test_attester_trusted_reviewers_and_override_log(self):
        self.write("README.md", "candidate\n")
        self.run_cli()
        raw = self.run_dir / "raw" / "primary.json"
        raw.write_text(json.dumps({"findings": []}), encoding="utf-8", newline="\n")
        payload = self.ingest_payload(evidence="Fixture primary review.",
                                      execution={"reference": "primary/run-1", "tool": "host",
                                                 "tool_version": "fixture",
                                                 "outcome": "passed", "exit_code": 0,
                                                 "artifacts": [{"reference": "raw/primary.json",
                                                                "sha256": hashlib.sha256(raw.read_bytes()).hexdigest()}]})
        payload_path = self.root / "ingest-payload.json"
        payload_path.write_text(json.dumps(payload), encoding="utf-8", newline="\n")
        ingested = self.cli("ingest-review", "--run-dir", self.run_dir, "--reviewer", "host",
                            "--role", "primary", "--file", str(payload_path))
        self.assertIn(ingested.returncode, (0, 1), ingested.stderr)
        report_path = self.run_dir / "report.json"
        report = json.loads(report_path.read_text(encoding="utf-8"))
        finding = next(f for f in report["findings"] if f["rule"] == "gitleaks:fake-secret")
        finding["state"] = "refuted"
        finding["blocking"] = False
        report_path.write_text(json.dumps(report), encoding="utf-8", newline="\n")
        self.republish_final()
        trusted = self.root / "trusted-reviewers.json"
        trusted.write_text(json.dumps({"host-ingested": "host"}), encoding="utf-8", newline="\n")
        log = self.root / "override-log.jsonl"
        result = self.attest("--accept-state", finding["fingerprint"],
                             "--accept-unvalidated", "primary/run-1",
                             "--trusted-reviewers", str(trusted),
                             "--override-log", str(log))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("accept_state", log.read_text(encoding="utf-8"))
        trusted.write_text("{}", encoding="utf-8", newline="\n")
        refused = self.attest("--accept-state", finding["fingerprint"],
                              "--accept-unvalidated", "primary/run-1",
                              "--trusted-reviewers", str(trusted))
        self.assertEqual(refused.returncode, 2)
        self.assertIn("trusted", refused.stderr)

    def test_supabase_migration_digest_binds_ruleset(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("review_under_test", REVIEW)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = self.root / "source"
        (source / "supabase" / "migrations").mkdir(parents=True)
        migration = source / "supabase" / "migrations" / "001.sql"
        migration.write_text("select 1;\n", encoding="utf-8", newline="\n")
        before = module.ruleset_sha256s({}, self.repo, source)
        migration.write_text("select 2;\n", encoding="utf-8", newline="\n")
        after = module.ruleset_sha256s({}, self.repo, source)
        self.assertNotEqual(before.get("supabase"), after.get("supabase"))


    def test_strict_run_rejects_candidate_reviewgate_config(self):
        self.write("README.md", "candidate\n")
        (self.repo / "reviewgate.json").write_text('{"commands": {}}', encoding="utf-8", newline="\n")
        sha = hashlib.sha256(self.policy.read_bytes()).hexdigest()
        result = self.cli("run", "--repo", self.repo, "--run-dir", self.run_dir,
                          "--profile", self.policy, "--strict", "--policy-sha256", sha)
        self.assertEqual(result.returncode, 2)
        self.assertIn("candidate reviewgate.json is not trusted", result.stderr + result.stdout)

    def test_occurrence_state_requires_attester_acceptance(self):
        self.write("README.md", "candidate\n")
        self.run_cli()
        report = self.report()
        finding = next(f for f in report["findings"] if f["rule"] == "gitleaks:fake-secret")
        fp = finding["fingerprint"]
        triaged = self.cli("triage", "--run-dir", self.run_dir, "--fingerprint", fp,
                           "--occurrence", "gitleaks:3", "--state", "refuted",
                           "--reason", "Fixture occurrence refuted.")
        self.assertIn(triaged.returncode, (0, 1), triaged.stderr)
        refused = self.attest()
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("state differs", refused.stderr)
        override_log = self.root / "override-log.jsonl"
        accepted = self.attest("--accept-occurrence-state", f"{fp}:gitleaks:3:refuted",
                               "--override-log", str(override_log))
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertIn("accept_occurrence_state", override_log.read_text(encoding="utf-8"))

    def test_supabase_schema_identity_hook_binds_step(self):
        self.policy.write_text(json.dumps({
            "version": 1, "required_checks": ["database-policy-tests"]}), encoding="utf-8")
        identity = self.bin / "fake_identity.py"
        identity.write_text("import sys\nprint('schema-v1')\n", encoding="utf-8", newline="\n")
        config = self.config()
        data = json.loads(config.read_text(encoding="utf-8"))
        data["executables"]["supabase"] = [sys.executable, str(self.bin / "fake_supabase.py")]
        data["supabase"] = {"schema_identity_command": [sys.executable, str(identity)]}
        config.write_text(json.dumps(data), encoding="utf-8")
        self.write("db/schema.sql", "create table t (id int);\n")
        result = self.run_cli(config=config)
        state = json.loads((self.run_dir / "state.json").read_text(encoding="utf-8"))
        step = state["steps"]["database-policy-tests"]
        self.assertEqual(step["outcome"], "passed")
        self.assertRegex(step.get("schema_identity_sha256", ""), r"^[0-9a-f]{64}$")
        attested = self.attest("--require-schema-identity",
                               "--accept-unvalidated", "database-policy-tests/run-1",
                               "--accept-unvalidated", "database-lint/run-1")
        self.assertEqual(attested.returncode, 0, attested.stderr)
        data["supabase"] = {}
        config.write_text(json.dumps(data), encoding="utf-8")
        other = self.root / "run-two"
        self.run_cli(config=config, run_dir=other)
        refused = subprocess.run(
            [sys.executable, str(ATTEST), str(other / "report.json"), "--run-dir", str(other),
             "--repo", self.repo, "--issuer", "Fixture operator",
             "--output", str(other / "attestation.json"), "--require-schema-identity",
             "--accept-unvalidated", "database-policy-tests/run-1",
             "--accept-unvalidated", "database-lint/run-1"],
            cwd=self.repo, capture_output=True, text=True)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("schema identity", refused.stderr)

    def test_supabase_expected_schema_pin_mismatch_downgrades_step(self):
        self.policy.write_text(json.dumps({
            "version": 1, "required_checks": ["database-policy-tests"]}), encoding="utf-8")
        identity = self.bin / "fake_identity.py"
        identity.write_text("import sys\nprint('schema-v1')\n", encoding="utf-8", newline="\n")
        config = self.config()
        data = json.loads(config.read_text(encoding="utf-8"))
        data["executables"]["supabase"] = [sys.executable, str(self.bin / "fake_supabase.py")]
        data["supabase"] = {"schema_identity_command": [sys.executable, str(identity)],
                            "expected_schema_sha256": "0" * 64}
        config.write_text(json.dumps(data), encoding="utf-8")
        self.write("db/schema.sql", "create table t (id int);\n")
        result = self.run_cli(config=config)
        self.assertEqual(result.returncode, 1, result.stderr)
        state = json.loads((self.run_dir / "state.json").read_text(encoding="utf-8"))
        step = state["steps"]["database-policy-tests"]
        self.assertEqual(step["outcome"], "error")
        self.assertTrue(step.get("schema_identity_mismatch"))
        refused = self.attest("--require-schema-identity",
                              "--accept-unvalidated", "database-policy-tests/run-1",
                              "--accept-unvalidated", "database-lint/run-1")
        self.assertNotEqual(refused.returncode, 0)
        self.assertTrue("does not match" in refused.stderr or "cannot attest" in refused.stderr,
                        refused.stderr)
        data["supabase"]["expected_schema_sha256"] = step["schema_identity_sha256"]
        config.write_text(json.dumps(data), encoding="utf-8")
        other = self.root / "run-two"
        self.run_cli(config=config, run_dir=other)
        state = json.loads((other / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["steps"]["database-policy-tests"]["outcome"], "passed")

    def test_child_tool_env_is_scrubbed_of_secrets(self):
        self.policy.write_text(json.dumps({
            "version": 1, "required_checks": ["secret-scan"]}), encoding="utf-8")
        dump = self.bin / "envdump.py"
        lines = ["import json, os", "out = os.environ.get('FAKE_ENV_OUT')",
                 "open(out, 'w').write(json.dumps(sorted(os.environ))) if out else None",
                 "print('gitleaks 8.0')"]
        dump.write_text(chr(10).join(lines) + chr(10), encoding="utf-8", newline="\n")
        config = self.config()
        data = json.loads(config.read_text(encoding="utf-8"))
        data["executables"]["gitleaks"] = [sys.executable, str(dump)]
        config.write_text(json.dumps(data), encoding="utf-8")
        out = self.root / "env-keys.json"
        self.write("README.md", "candidate\n")
        self.run_cli(config=config, env={"FAKE_ENV_OUT": str(out),
                                         "REVIEWGATE_TEST_SECRET": "s3cr3t",
                                         "MY_API_KEY": "s3cr3t"})
        keys = json.loads(out.read_text(encoding="utf-8"))
        self.assertNotIn("REVIEWGATE_TEST_SECRET", keys)
        self.assertNotIn("MY_API_KEY", keys)
        self.assertIn("PATH", [k.upper() for k in keys])
        self.assertIn("FAKE_ENV_OUT", keys)

    def test_partial_ai_output_preserves_findings_without_coverage(self):
        self.write("auth/policy.ts", "export const canRead = true\n")
        result = self.run_cli(env={"FAKE_OQ_MODE": "partial", "FAKE_GITLEAKS_MODE": "clean"})
        self.assertIn(result.returncode, (0, 1), result.stderr)
        state = json.loads((self.run_dir / "state.json").read_text(encoding="utf-8"))
        step = state["steps"]["review:openqodex"]
        self.assertTrue(step.get("partial"))
        self.assertEqual(step.get("coverage_paths"), [])
        report = self.report()
        self.assertTrue(any(f["rule"] == "openqodex:partial-rule" for f in report["findings"]))
        self.assertNotEqual(report["verdict"], "PASS")


if __name__ == "__main__":
    unittest.main()
