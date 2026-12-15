"""V5.1 product readiness tests: SARIF output and doctor V5 matrix."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills/code-quality-gate/scripts"
REVIEW = SCRIPTS / "review.py"


class SarifTests(unittest.TestCase):
    def test_report_format_sarif_maps_findings_without_raw_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            run_dir.mkdir()
            secret = "SENTINEL-EVIDENCE-SECRET"
            report = {
                "version": 2, "verdict": "FAIL", "plan_id": "p1", "snapshot_id": "s1",
                "findings": [
                    {"id": "f1", "rule": "sql-rls", "category": "security",
                     "severity": "critical", "state": "confirmed",
                     "title": "Missing tenant predicate", "path": "src/a.ts", "line": 12,
                     "evidence": secret, "fingerprint": "a" * 64},
                    {"id": "f2", "rule": "style-note", "category": "frontend",
                     "severity": "low", "state": "open",
                     "title": "Minor note", "path": "../escape.ts", "line": 0},
                    {"id": "f3", "rule": "abs-path", "category": "security",
                     "severity": "high", "state": "open",
                     "title": "Absolute path", "path": "/home/runner/secret.ts", "line": 3},
                    {"id": "f4", "rule": "win-path", "category": "security",
                     "severity": "high", "state": "open",
                     "title": "Windows path", "path": "C:\\Users\\secret.ts", "line": 4},
                    {"id": "f5", "rule": "win-traversal", "category": "security",
                     "severity": "high", "state": "open",
                     "title": "Windows traversal", "path": "..\\escape.ts", "line": 5},
                ],
            }
            plan = {"plan_id": "p1", "snapshot_id": "s1"}
            (run_dir / "report.json").write_text(json.dumps(report), encoding="utf-8")
            (run_dir / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
            out = Path(tmp) / "out.sarif"
            result = subprocess.run(
                [sys.executable, str(REVIEW), "report", "--run-dir", str(run_dir),
                 "--format", "sarif", "--out", str(out)],
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            text = out.read_text(encoding="utf-8")
            self.assertNotIn(secret, text)
            sarif = json.loads(text)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "ReviewGate")
        self.assertEqual(len(run["results"]), 5)
        levels = {item["ruleId"]: item["level"] for item in run["results"]}
        self.assertEqual(levels, {
            "sql-rls": "error", "style-note": "note", "abs-path": "error",
            "win-path": "error", "win-traversal": "error"})
        paths = {item["ruleId"]: item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                 for item in run["results"]}
        self.assertEqual(paths["sql-rls"], "src/a.ts")
        self.assertEqual(paths["style-note"], "unknown")
        self.assertEqual(paths["abs-path"], "unknown")
        self.assertEqual(paths["win-path"], "unknown")
        self.assertEqual(paths["win-traversal"], "unknown")
        self.assertEqual({rule["id"] for rule in run["tool"]["driver"]["rules"]},
                         {"sql-rls", "style-note", "abs-path", "win-path", "win-traversal"})


class DoctorReadinessTests(unittest.TestCase):
    def test_doctor_json_exposes_v5_readiness_without_release_claim(self):
        result = subprocess.run(
            [sys.executable, str(REVIEW), "doctor", "--json"],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        matrix = payload["v5_readiness"]
        self.assertIn("graph", matrix)
        self.assertIn("worker", matrix)
        self.assertIn("HOSTILE_QUALIFICATION_PENDING", matrix["states"])
        self.assertIn("QUALITY_NOT_ESTABLISHED", matrix["states"])
        self.assertFalse(matrix["release_qualified"])
        self.assertIn("0.29.0", matrix["graph"]["disabled_versions"])


if __name__ == "__main__":
    unittest.main()
