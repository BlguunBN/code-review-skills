"""Optional real-tool integration tests. Skipped unless GATE_REAL_INTEGRATION=1.

These exercise the real gitleaks / osv-scanner binaries against isolated
synthetic temp repos. They never run in the default suite and never touch
any live checkout.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REVIEW = ROOT / "skills/code-quality-gate/scripts/review.py"
ENABLED = os.environ.get("GATE_REAL_INTEGRATION") == "1"


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


@unittest.skipUnless(ENABLED, "set GATE_REAL_INTEGRATION=1 to run real-tool tests")
class RealIntegrationTests(unittest.TestCase):
    def make_repo(self, content):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        repo = Path(tmp.name) / "repo"
        repo.mkdir()
        git(repo, "init", "--quiet")
        git(repo, "config", "user.email", "fixture@example.invalid")
        git(repo, "config", "user.name", "Fixture")
        (repo / "app.py").write_text(content, encoding="utf-8")
        git(repo, "add", ".")
        git(repo, "commit", "--quiet", "-m", "seed")
        return tmp, repo

    def run_gate(self, repo, required, executables, extra_config=None):
        run_dir = repo.parent / "run"
        config = repo.parent / "config.json"
        policy = repo.parent / "policy.json"
        merged = {"executables": executables}
        merged.update(extra_config or {})
        config.write_text(json.dumps(merged), encoding="utf-8")
        policy.write_text(json.dumps({"version": 1, "required_checks": required}), encoding="utf-8")
        base = subprocess.run(["git", "-C", str(repo), "rev-list", "--max-parents=0", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip()
        result = subprocess.run([sys.executable, str(REVIEW), "run", "--repo", str(repo),
                                 "--scope", "committed", "--base", base, "--profile", str(policy),
                                 "--run-dir", str(run_dir), "--config", str(config)],
                                capture_output=True, text=True, timeout=600)
        state = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
        return result, state

    @unittest.skipUnless(shutil.which("gitleaks"), "gitleaks not installed")
    def test_real_gitleaks_finds_synthetic_secret(self):
        _tmp, repo = self.make_repo('token = "ghp_1234567890abcdefghijklmnopqrstuvwx"\n')
        _result, state = self.run_gate(repo, ["secret-scan"], {"gitleaks": "gitleaks"})
        step = state["steps"]["secret-scan"]
        self.assertEqual(step["outcome"], "findings")
        self.assertTrue(step["findings"])
        self.assertTrue(step["findings"][0].get("occurrences"))

    @unittest.skipUnless(shutil.which("osv-scanner"), "osv-scanner not installed")
    def test_real_osv_scanner_runs_against_workspace(self):
        _tmp, repo = self.make_repo("print('hello')\n")
        (repo / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
        git(repo, "add", ".")
        git(repo, "commit", "--quiet", "-m", "deps")
        _result, state = self.run_gate(repo, ["dependency-scan"], {"osv-scanner": "osv-scanner"})
        step = state["steps"]["dependency-scan"]
        # Offline environments may fail to fetch the vulnerability DB; either
        # a findings outcome or an honest error outcome is acceptable here.
        # A silent passed outcome on a vulnerable pin would not be.
        self.assertIn(step["outcome"], ("findings", "error", "failed"))

    @unittest.skipUnless(shutil.which("zizmor"), "zizmor not installed")
    def test_real_zizmor_flags_template_injection(self):
        _tmp, repo = self.make_repo("print('hello')\n")
        workflow = repo / ".github" / "workflows" / "bad.yml"
        workflow.parent.mkdir(parents=True)
        workflow.write_text("name: t\non: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
                            "    steps:\n      - run: echo ${{ github.event.issue.title }}\n",
                            encoding="utf-8")
        git(repo, "add", ".")
        git(repo, "commit", "--quiet", "-m", "workflow")
        _result, state = self.run_gate(repo, ["workflow-analysis"], {"zizmor": shutil.which("zizmor")})
        step = state["steps"]["workflow-analysis"]
        self.assertEqual(step["outcome"], "findings")
        self.assertTrue(step["findings"])

    @unittest.skipUnless(shutil.which("semgrep"), "semgrep not installed")
    def test_real_semgrep_with_local_rule(self):
        _tmp, repo = self.make_repo("value = eval(input())\n")
        rule = repo.parent / "rules.yml"
        rule.write_text("rules:\n  - id: no-eval\n    languages: [python]\n"
                        "    severity: ERROR\n    message: eval is forbidden\n    pattern: eval(...)\n", encoding="utf-8")
        _result, state = self.run_gate(repo, ["static-source-analysis"],
                                       {"semgrep": shutil.which("semgrep")},
                                       {"semgrep": {"config": str(rule)}})
        step = state["steps"]["static-source-analysis"]
        self.assertEqual(step["outcome"], "findings")
        self.assertTrue(step["findings"])


if __name__ == "__main__":
    unittest.main()
