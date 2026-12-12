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
    print("gitleaks 9.9.9"); raise SystemExit(0)
counter = os.environ.get("FAKE_COUNTER")
if counter:
    open(counter, "a").write("gitleaks\\n")
out = args[args.index("--report-path") + 1]
if os.environ.get("FAKE_GITLEAKS_MODE") == "clean":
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
    print("osv-scanner 9.9.9"); raise SystemExit(0)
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
    print("openqodex 9.9.9"); raise SystemExit(0)
counter = os.environ.get("FAKE_COUNTER")
if counter:
    open(counter, "a").write("openqodex\\n")
out = args[args.index("--output") + 1]
json.dump({"findings": []}, open(out, "w"))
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
        self.counter = self.root / "counter.txt"
        self.run_dir = self.root / "run"
        self.policy = self.root / "policy.json"
        self.policy.write_text(json.dumps({"version": 1, "required_checks": ["secret-scan", "dependency-scan"]}),
                               encoding="utf-8")
        self.env = dict(os.environ)
        self.env["FAKE_COUNTER"] = str(self.counter)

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
        path = self.root / "review-config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        return path

    def cli(self, *args, env=None):
        return subprocess.run([sys.executable, REVIEW, *args], text=True, capture_output=True,
                              env=env or self.env, cwd=self.repo)

    def run_cli(self, config=None, strict=False):
        args = ["run", "--repo", self.repo, "--run-dir", self.run_dir, "--config", config or self.config(),
                "--profile", self.policy]
        if strict:
            args += ["--strict", "--policy-sha256", hashlib.sha256(self.policy.read_bytes()).hexdigest()]
        return self.cli(*args)

    def report(self):
        return json.loads((self.run_dir / "report.json").read_text(encoding="utf-8"))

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

    def test_triage_refuted_and_ingested_primary_passes_and_resumes(self):
        self.write("README.md", "candidate\n")
        self.run_cli()
        fp = self.report()["findings"][0]["fingerprint"]
        triaged = self.cli("triage", "--run-dir", self.run_dir, "--fingerprint", fp,
                           "--state", "refuted", "--reason", "fixture credential")
        self.assertEqual(triaged.returncode, 1, triaged.stderr)
        ingest = self.root / "primary.json"
        plan_paths = json.loads((self.run_dir / "plan.json").read_text(encoding="utf-8"))["paths"]
        ingest.write_text(json.dumps({"evidence": "host fixture review", "coverage_paths": plan_paths}), encoding="utf-8")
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
        plan_paths = json.loads((self.run_dir / "plan.json").read_text(encoding="utf-8"))["paths"]
        ingest.write_text(json.dumps({
            "evidence": "external fixture primary", "coverage_paths": plan_paths,
            "execution": {"reference": "primary/run-1", "tool": "fixture-primary", "tool_version": "1",
                          "outcome": "passed", "exit_code": 0,
                          "artifacts": [{"reference": "raw/primary.json",
                                         "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}]},
        }), encoding="utf-8")
        passed = self.cli("ingest-review", "--run-dir", self.run_dir, "--file", ingest,
                          "--reviewer", "host", "--role", "primary")
        self.assertEqual(passed.returncode, 0, passed.stderr)
        attestation = self.root / "attestation.json"
        attest = subprocess.run([sys.executable, ATTEST, str(self.run_dir / "report.json"),
                                 "--run-dir", self.run_dir, "--repo", self.repo,
                                 "--issuer", "Fixture operator", "--output", attestation],
                                text=True, capture_output=True, env=self.env)
        self.assertEqual(attest.returncode, 0, attest.stderr)
        verify = self.cli("verify", "--repo", self.repo, "--run-dir", self.run_dir, "--profile", self.policy,
                          "--strict", "--policy-sha256", hashlib.sha256(self.policy.read_bytes()).hexdigest(),
                          "--attestation", attestation,
                          "--attestation-sha256", hashlib.sha256(attestation.read_bytes()).hexdigest())
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertEqual(json.loads(verify.stdout)["verification"]["execution_evidence"], "externally-attested")
        (self.run_dir / "raw" / "secret-scan.json").write_text("[]", encoding="utf-8")
        tampered = subprocess.run([sys.executable, ATTEST, str(self.run_dir / "report.json"),
                                   "--run-dir", self.run_dir, "--repo", self.repo,
                                   "--issuer", "Fixture operator", "--output", attestation],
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


if __name__ == "__main__":
    unittest.main()
