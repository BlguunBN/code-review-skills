import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REVIEW = ROOT / "skills" / "code-quality-gate" / "scripts" / "review.py"

FAKE_GITLEAKS = """
import json, os, sys
if "--version" in sys.argv:
    print(os.environ.get("FAKE_GITLEAKS_VERSION", "gitleaks 8.28.0")); raise SystemExit(0)
out = sys.argv[sys.argv.index("--report-path") + 1]
json.dump([], open(out, "w"))
raise SystemExit(0)
"""

FAKE_OSV = """
import json, os, sys
if "--version" in sys.argv:
    print("osv-scanner 2.7.1"); raise SystemExit(0)
out = sys.argv[sys.argv.index("--output-file") + 1]
json.dump({"results": [{"packages": []}]}, open(out, "w"))
raise SystemExit(0)
"""


class CliV4Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.run_dir = self.root / "run"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.bin / "fake_gitleaks.py").write_text(FAKE_GITLEAKS, encoding="utf-8", newline="\n")
        (self.bin / "fake_osv.py").write_text(FAKE_OSV, encoding="utf-8", newline="\n")
        self.git("init", "--quiet", "-b", "main")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "user.name", "Fixture")
        (self.repo / "README.md").write_text("baseline\n", encoding="utf-8", newline="\n")
        self.git("add", "README.md")
        self.git("commit", "--quiet", "-m", "baseline")
        self.policy = self.root / "policy.json"
        self.policy.write_text(json.dumps({
            "version": 1,
            "required_checks": ["secret-scan", "dependency-scan"],
        }), encoding="utf-8", newline="\n")
        self.config_path = self.root / "review-config.json"
        self.config_path.write_text(json.dumps({
            "input_sha256": {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
                             for path in self.bin.glob("*.py")},
            "executables": {
                "gitleaks": [sys.executable, str(self.bin / "fake_gitleaks.py")],
                "osv-scanner": [sys.executable, str(self.bin / "fake_osv.py")],
            },
        }), encoding="utf-8", newline="\n")

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True)

    def write(self, path, text):
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")

    def cli(self, *args):
        return subprocess.run([sys.executable, str(REVIEW), *args],
                              cwd=self.repo, capture_output=True, text=True)

    def run_clean(self, *extra):
        return self.cli("run", "--repo", self.repo, "--run-dir", self.run_dir,
                        "--profile", self.policy, "--config", self.config_path, *extra)

    def test_doctor_json(self):
        result = self.cli("doctor", "--repo", self.repo, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        envelope = json.loads(result.stdout)
        self.assertEqual(envelope["schema_version"], 1)
        self.assertEqual(envelope["command"], "doctor")
        self.assertTrue(envelope["tools"]["git"]["available"])

    def test_init_writes_once_and_refuses_overwrite(self):
        result = self.cli("init", "--repo", self.repo)
        self.assertEqual(result.returncode, 0, result.stderr)
        config = json.loads((self.repo / "reviewgate.json").read_text(encoding="utf-8"))
        self.assertFalse(config["trusted"])
        refused = self.cli("init", "--repo", self.repo)
        self.assertEqual(refused.returncode, 2)
        forced = self.cli("init", "--repo", self.repo, "--force")
        self.assertEqual(forced.returncode, 0, forced.stderr)

    def test_run_status_findings_report_flow(self):
        self.write("README.md", "candidate\n")
        ran = self.run_clean()
        self.assertIn(ran.returncode, (0, 1), ran.stderr)
        status = self.cli("status", "--run-dir", self.run_dir, "--json")
        self.assertEqual(status.returncode, 0, status.stderr)
        envelope = json.loads(status.stdout)
        plan = json.loads((self.run_dir / "plan.json").read_text(encoding="utf-8"))
        self.assertEqual(envelope["plan_id"], plan["plan_id"])
        findings = self.cli("findings", "--run-dir", self.run_dir, "--severity", "high")
        self.assertEqual(findings.returncode, 0, findings.stderr)
        self.assertIn("0 finding(s) shown", findings.stdout)
        report = self.cli("report", "--run-dir", self.run_dir)
        self.assertEqual(report.returncode, 0, report.stderr)
        self.assertIn("Verdict:", report.stdout)

    def test_run_json_envelope_is_single_json_on_stdout(self):
        self.write("README.md", "candidate\n")
        result = self.run_clean("--json")
        envelope = json.loads(result.stdout)
        self.assertEqual(envelope["command"], "run")
        self.assertEqual(envelope["schema_version"], 1)
        self.assertIn("verdict", envelope)
        self.assertIsInstance(envelope["missing_checks"], list)

    def test_review_mode_floor_never_weakens_policy(self):
        self.write("auth/policy.ts", "export const canRead = true\n")
        result = self.cli("review", "--repo", self.repo, "--run-dir", self.run_dir,
                          "--profile", self.policy, "--config", self.config_path,
                          "--mode", "fast", "--json")
        self.assertIn(result.returncode, (0, 1), result.stderr)
        plan = json.loads((self.run_dir / "plan.json").read_text(encoding="utf-8"))
        self.assertEqual(plan["mode"], "DEEP")

    def test_verify_json_after_ingest_pass(self):
        self.write("README.md", "candidate\n")
        self.run_clean()
        plan = json.loads((self.run_dir / "plan.json").read_text(encoding="utf-8"))
        artifact = self.run_dir / "raw" / "primary.json"
        artifact.write_text("{}\n", encoding="utf-8", newline="\n")
        payload = {"snapshot_id": plan["snapshot_id"], "plan_id": plan["plan_id"],
                   "evidence": "Fixture primary review.", "coverage_paths": plan["paths"],
                   "execution": {"reference": "primary/run-1", "tool": "host", "tool_version": "fixture",
                                 "outcome": "passed", "exit_code": 0,
                                 "artifacts": [{"reference": "raw/primary.json",
                                                "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}]}}
        payload_path = self.root / "ingest.json"
        payload_path.write_text(json.dumps(payload), encoding="utf-8", newline="\n")
        ingested = self.cli("ingest-review", "--run-dir", self.run_dir, "--reviewer", "host",
                            "--role", "primary", "--file", str(payload_path))
        self.assertEqual(ingested.returncode, 0, ingested.stderr)
        verified = self.cli("verify", "--run-dir", self.run_dir, "--repo", self.repo,
                            "--profile", self.policy, "--json")
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(json.loads(verified.stdout)["verdict"], "PASS")

    def test_pre_pr_json_envelope_on_missing_policy(self):
        self.write("README.md", "candidate\n")
        result = self.cli("pre-pr", "--repo", self.repo, "--run-dir", self.run_dir, "--json")
        envelope = json.loads(result.stdout)
        self.assertEqual(envelope["command"], "pre-pr")
        self.assertEqual(result.returncode, 2)


    def test_pre_pr_pending_attestation_then_verified(self):
        previous_key = os.environ.get("GATE_ATTESTATION_KEY")
        os.environ["GATE_ATTESTATION_KEY"] = "fixture-key"

        def restore_key():
            if previous_key is None:
                os.environ.pop("GATE_ATTESTATION_KEY", None)
            else:
                os.environ["GATE_ATTESTATION_KEY"] = previous_key

        self.addCleanup(restore_key)
        self.write("README.md", "candidate\n")
        sha = hashlib.sha256(self.policy.read_bytes()).hexdigest()
        pin = hashlib.sha256(self.config_path.read_bytes()).hexdigest()
        strict_run = self.cli("run", "--repo", self.repo, "--run-dir", self.run_dir,
                              "--profile", self.policy, "--policy-sha256", sha,
                              "--config", self.config_path, "--config-sha256", pin, "--strict")
        self.assertIn(strict_run.returncode, (0, 1), strict_run.stderr)
        plan = json.loads((self.run_dir / "plan.json").read_text(encoding="utf-8"))
        primary_raw = self.run_dir / "raw" / "primary.json"
        primary_raw.write_text("{}\n", encoding="utf-8", newline="\n")
        payload = {"snapshot_id": plan["snapshot_id"], "plan_id": plan["plan_id"],
                   "evidence": "Fixture primary review.", "coverage_paths": plan["paths"],
                   "execution": {"reference": "primary/run-1", "tool": "host",
                                 "tool_version": "fixture-1", "outcome": "passed", "exit_code": 0,
                                 "artifacts": [{"reference": "raw/primary.json",
                                                "sha256": hashlib.sha256(primary_raw.read_bytes()).hexdigest()}]}}
        payload_path = self.root / "ingest.json"
        payload_path.write_text(json.dumps(payload), encoding="utf-8", newline="\n")
        ingested = self.cli("ingest-review", "--run-dir", self.run_dir, "--reviewer", "host",
                            "--role", "primary", "--file", str(payload_path))
        self.assertEqual(ingested.returncode, 0, ingested.stderr)
        attestation = self.root / "attestation.json"
        attester = ROOT / "skills" / "code-quality-gate" / "scripts" / "attest-report.py"
        attested = subprocess.run([sys.executable, str(attester), str(self.run_dir / "report.json"),
                                   "--run-dir", self.run_dir, "--repo", self.repo,
                                   "--issuer", "Fixture operator", "--output", str(attestation),
                                   "--accept-unvalidated", "primary/run-1"],
                                  cwd=self.repo, capture_output=True, text=True)
        self.assertEqual(attested.returncode, 0, attested.stderr)
        pending = self.cli("pre-pr", "--repo", self.repo, "--run-dir", self.run_dir,
                           "--profile", self.policy, "--policy-sha256", sha,
                           "--config", self.config_path, "--config-sha256", pin, "--json")
        self.assertEqual(pending.returncode, 1, pending.stderr)
        self.assertEqual(json.loads(pending.stdout)["readiness"], "pending_attestation")
        unpinned = self.cli("pre-pr", "--repo", self.repo, "--run-dir", self.run_dir,
                            "--profile", self.policy, "--policy-sha256", sha,
                            "--config", self.config_path, "--config-sha256", pin, "--attestation", attestation, "--json")
        self.assertEqual(unpinned.returncode, 2, unpinned.stderr)
        attestation_sha = hashlib.sha256(attestation.read_bytes()).hexdigest()
        verified = self.cli("pre-pr", "--repo", self.repo, "--run-dir", self.run_dir,
                            "--profile", self.policy, "--policy-sha256", sha,
                            "--config", self.config_path, "--config-sha256", pin, "--attestation", attestation,
                            "--attestation-sha256", attestation_sha, "--json")
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(json.loads(verified.stdout)["readiness"], "verified_pass")

    def test_forged_attestation_flag_does_not_yield_verified_pass(self):
        self.run_clean()
        state_path = self.run_dir / "state.json"
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state["attestation_verified"] = True
        state_path.write_text(json.dumps(state), encoding="utf-8", newline="\n")
        status = self.cli("status", "--run-dir", self.run_dir, "--json")
        self.assertIn(status.returncode, (0, 1), status.stderr)
        self.assertEqual(json.loads(status.stdout)["readiness"], "incomplete")
        report_path = self.run_dir / "report.json"
        report = json.loads(report_path.read_text(encoding="utf-8"))
        report["verdict"] = "PASS"
        report_path.write_text(json.dumps(report), encoding="utf-8", newline="\n")
        state["attestation_verified"] = {
            "report_sha256": hashlib.sha256(report_path.read_bytes()).hexdigest(),
            "attestation_sha256": "0" * 64}
        state_path.write_text(json.dumps(state), encoding="utf-8", newline="\n")
        forged = self.cli("status", "--run-dir", self.run_dir, "--json")
        self.assertEqual(json.loads(forged.stdout)["readiness"], "consistency_pass")

    def test_json_envelopes_match_response_schema(self):
        self.write("README.md", "candidate\n")
        schema = json.loads((ROOT / "skills" / "code-quality-gate" / "schemas" / "cli-response.json").read_text(encoding="utf-8"))
        required = set(schema["required"])
        allowed = set(schema["properties"])
        self.run_clean()
        results = [
            self.cli("doctor", "--repo", self.repo, "--json"),
            self.cli("preflight", "--repo", self.repo, "--json"),
            self.cli("status", "--run-dir", self.run_dir, "--json"),
            self.cli("findings", "--run-dir", self.run_dir, "--json"),
            self.cli("report", "--run-dir", self.run_dir, "--format", "json", "--json"),
            self.cli("verify", "--run-dir", self.run_dir, "--repo", self.repo,
                     "--profile", self.policy, "--json"),
        ]
        for result in results:
            envelope = json.loads(result.stdout)
            self.assertTrue(required <= set(envelope), envelope)
            self.assertTrue(set(envelope) <= allowed, set(envelope) - allowed)
            self.assertIsInstance(envelope["required_checks"], list)
            self.assertIsInstance(envelope["findings"], int)
            self.assertEqual(envelope["finding_count"], envelope["findings"])
            self.assertIn(envelope["readiness"], schema["properties"]["readiness"]["enum"])

    def test_in_repo_run_dir_must_be_gitignored(self):
        self.write("README.md", "candidate\n")
        inside = self.repo / "run"
        rejected = self.cli("run", "--repo", self.repo, "--run-dir", inside,
                            "--profile", self.policy, "--config", self.config_path)
        self.assertEqual(rejected.returncode, 2, rejected.stderr)
        self.assertIn("gitignored", rejected.stderr)
        (self.repo / ".gitignore").write_text("run/\n", encoding="utf-8", newline="\n")
        allowed = self.cli("run", "--repo", self.repo, "--run-dir", inside,
                           "--profile", self.policy, "--config", self.config_path)
        self.assertIn(allowed.returncode, (0, 1), allowed.stderr)

    def test_strict_refuses_in_repo_config_without_pin(self):
        self.write("README.md", "candidate\n")
        local = self.repo / "local-config.json"
        local.write_text(self.config_path.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
        sha = hashlib.sha256(self.policy.read_bytes()).hexdigest()
        refused = self.cli("run", "--repo", self.repo, "--run-dir", self.run_dir,
                           "--profile", self.policy, "--policy-sha256", sha,
                           "--strict", "--config", local)
        self.assertEqual(refused.returncode, 2, refused.stderr)
        self.assertIn("pin", refused.stderr)
        pin = hashlib.sha256(local.read_bytes()).hexdigest()
        pinned = self.cli("run", "--repo", self.repo, "--run-dir", self.run_dir,
                          "--profile", self.policy, "--policy-sha256", sha,
                          "--strict", "--config", local, "--config-sha256", pin)
        self.assertIn(pinned.returncode, (0, 1), pinned.stderr)
        wrong = self.cli("run", "--repo", self.repo, "--run-dir", self.run_dir,
                         "--profile", self.policy, "--policy-sha256", sha,
                         "--strict", "--config", local, "--config-sha256", "0" * 64)
        self.assertEqual(wrong.returncode, 2, wrong.stderr)
        self.assertIn("digest does not match", wrong.stderr)


if __name__ == "__main__":
    unittest.main()
