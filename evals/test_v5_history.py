"""V5 D5 history tests: finalized-run index is derived data only."""

import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "code-quality-gate" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import history
import run_guard
import store
import scanners

SECRET = "SENTINEL-SECRET-DO-NOT-INDEX"


def make_run(tmp, name="run", verdict="PASS", findings=None):
    run_dir = Path(tmp) / name
    run_dir.mkdir(parents=True)
    plan = {"plan_id": "plan-1", "snapshot_id": "snap-1", "mode": "DEEP",
            "required_checks": ["secret-scan"], "paths": ["src/a.ts"]}
    state = {"repo_id": "repo-x", "config_sha256": "c" * 64,
             "config_source": "explicit", "execution_manifest": {},
             "steps": {
                 "secret-scan": {"id": "secret-scan", "tool": "gitleaks", "outcome": "passed",
                                 "findings": [], "artifacts": []},
                 "review:primary": {"id": "review:primary", "tool": "openqodex",
                                    "outcome": "findings", "findings": [], "artifacts": []}}}
    report = {"version": 2, "plan_id": "plan-1", "snapshot_id": "snap-1",
              "verdict": verdict,
              "checks": [{"id": "secret-scan", "snapshot_id": "snap-1", "status": "PASS",
                          "evidence": "ran", "finding_refs": []}],
              "reviews": [{"reviewer": "host", "role": "primary",
                           "snapshot_id": "snap-1", "status": "PASS",
                           "evidence": "host", "finding_refs": [], "coverage": ["src/a.ts"]}],
              "findings": findings if findings is not None else [
                  {"fingerprint": "a" * 64, "state": "refuted", "severity": "high",
                   "evidence": SECRET}]}
    (run_dir / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
    (run_dir / "state.json").write_text(json.dumps(state), encoding="utf-8")
    (run_dir / "report.json").write_text(json.dumps(report), encoding="utf-8")
    for _step in state["steps"].values():
        _step.setdefault("plan_id", "plan-1")
        _step.setdefault("snapshot_id", "snap-1")
        _step.setdefault("config_sha256", "c" * 64)
        _step.setdefault("tool_version", "1")
        _step.setdefault("exit_code", 0)
        _step["executable_parts"] = [_step["tool"]]
        _step["executable_sha256"] = scanners.executable_identity([_step["tool"]])[1]
    state["execution_manifest"] = store.execution_manifest(plan, state)
    (run_dir / "state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")
    run_guard.publish_final(run_dir, state)
    return run_dir


class HistoryTests(unittest.TestCase):

    def test_index_twice_recent_len1_and_other_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "history.db"
            run_dir = make_run(tmp)
            before = hashlib.sha256((run_dir / "report.json").read_bytes()).hexdigest()
            history.index_run(db, run_dir, "repo-x")
            history.index_run(db, run_dir, "repo-x")
            rows = history.recent(db, "repo-x")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["verdict"], "PASS")
            self.assertEqual(rows[0]["plan_id"], "plan-1")
            self.assertEqual(rows[0]["feedback"], {"a" * 64: "refuted"})
            self.assertEqual(history.recent(db, "other"), [])
            after = hashlib.sha256((run_dir / "report.json").read_bytes()).hexdigest()
            self.assertEqual(before, after)

    def test_repo_id_defaults_from_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "history.db"
            run_dir = make_run(tmp)
            history.index_run(db, run_dir)
            self.assertEqual(len(history.recent(db, "repo-x")), 1)

    def test_unfinalized_run_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = make_run(tmp)
            (run_dir / run_guard.FINAL_NAME).unlink()
            with self.assertRaises(ValueError):
                history.index_run(Path(tmp) / "h.db", run_dir, "repo-x")

    def test_locked_db_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "history.db"
            run_dir = make_run(tmp)
            history.index_run(db, run_dir, "repo-x")
            locker = sqlite3.connect(str(db), timeout=1.0)
            try:
                locker.execute("BEGIN IMMEDIATE")
                locker.execute(
                    "INSERT INTO runs (repo_id, report_sha256) VALUES ('x', 'y')")
                with self.assertRaises(sqlite3.OperationalError):
                    history.index_run(db, run_dir, "repo-x")
            finally:
                locker.rollback()
                locker.close()

    def test_limit_and_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "history.db"
            older = make_run(tmp, "older")
            newer = make_run(tmp, "newer", verdict="FAIL")
            old_mtime = (older / run_guard.FINAL_NAME).stat().st_mtime
            new_mtime = old_mtime + 100
            os.utime(older / run_guard.FINAL_NAME, (old_mtime, old_mtime))
            os.utime(newer / run_guard.FINAL_NAME, (new_mtime, new_mtime))
            history.index_run(db, older, "repo-x")
            history.index_run(db, newer, "repo-x")
            rows = history.recent(db, "repo-x", limit=1)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["verdict"], "FAIL")

    def test_secret_not_stored_in_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "history.db"
            run_dir = make_run(tmp)
            history.index_run(db, run_dir, "repo-x")
            self.assertNotIn(SECRET.encode(), db.read_bytes())

    def test_recent_missing_db_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(history.recent(Path(tmp) / "nope.db", "repo-x"), [])


    def test_cli_index_run_prints_row(self):
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = make_run(Path(tmp) / "run1")
            db = Path(tmp) / "hist.db"
            result = subprocess.run(
                [sys.executable, str(SCRIPTS / "review.py"), "history", "--db", str(db),
                 "--repo-id", "repo-x", "--index-run", str(run_dir)],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("plan-1", result.stdout)

    def test_cli_locked_db_rc2_no_traceback(self):
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = make_run(Path(tmp) / "run1")
            db = Path(tmp) / "hist.db"
            history.index_run(db, run_dir, "repo-x")
            locker = sqlite3.connect(str(db), timeout=1.0)
            locker.execute("BEGIN IMMEDIATE")
            locker.execute("INSERT INTO meta (schema_version) VALUES (1)")
            try:
                result = subprocess.run(
                    [sys.executable, str(SCRIPTS / "review.py"), "history", "--db", str(db),
                     "--repo-id", "repo-x", "--index-run", str(run_dir)],
                    capture_output=True, text=True)
            finally:
                locker.rollback()
                locker.close()
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertNotIn("Traceback", result.stderr)

    def test_repo_param_state_mismatch_and_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = make_run(Path(tmp) / "run1")
            with self.assertRaises(ValueError):
                history.index_run(Path(tmp) / "h.db", run_dir, "wrong")
            state = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
            del state["repo_id"]
            state["execution_manifest"] = store.execution_manifest(
                json.loads((run_dir / "plan.json").read_text(encoding="utf-8")), state)
            (run_dir / "state.json").write_text(json.dumps(state, indent=2), encoding="utf-8")
            run_guard.publish_final(run_dir, state)
            with self.assertRaises(ValueError):
                history.index_run(Path(tmp) / "h2.db", run_dir)

    def test_report_plan_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = make_run(Path(tmp) / "run1")
            report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
            report["plan_id"] = "evil-plan"
            (run_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
            state = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
            run_guard.publish_final(run_dir, state)
            with self.assertRaises(ValueError):
                history.index_run(Path(tmp) / "h.db", run_dir, "repo-x")

    def test_recent_zero_byte_db_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "empty.db"
            db.write_bytes(b"")
            self.assertEqual(history.recent(db, "repo-x"), [])
            self.assertEqual(db.stat().st_size, 0)


class HistoryMetricTests(unittest.TestCase):
    def test_metrics_summary_and_repeated_refutations(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "h.db"
            findings = [
                {"fingerprint": "a" * 64, "state": "refuted", "severity": "high", "evidence": ""},
                {"fingerprint": "b" * 64, "state": "confirmed", "severity": "critical", "evidence": ""},
            ]
            first = make_run(tmp, "r1", findings=findings)
            first_report = json.loads((first / "report.json").read_text(encoding="utf-8"))
            first_report["cost_usd"] = 2.0
            (first / "report.json").write_text(json.dumps(first_report), encoding="utf-8")
            first_state = json.loads((first / "state.json").read_text(encoding="utf-8"))
            run_guard.publish_final(first, first_state)
            second = make_run(tmp, "r2", verdict="FAIL", findings=findings)
            report = json.loads((second / "report.json").read_text(encoding="utf-8"))
            report["cost_usd"] = 4.0
            report["checks"].append({"id": "v5-challenge", "snapshot_id": "snap-1",
                                     "status": "FAIL", "evidence": "challenger disputed",
                                     "finding_refs": []})
            (second / "report.json").write_text(json.dumps(report), encoding="utf-8")
            state = json.loads((second / "state.json").read_text(encoding="utf-8"))
            run_guard.publish_final(second, state)
            history.index_run(db, first, "repo-x")
            history.index_run(db, second, "repo-x")
            rows = history.recent(db, "repo-x")
            self.assertTrue(rows[0]["metrics"]["challenge_dispositions"]["disputed"] == 1)
            summary = history.metrics_summary(db, "repo-x")
            self.assertEqual(summary["runs"], 2)
            self.assertEqual(summary["repeated_false_positives"], 1)
            self.assertEqual(summary["finding_recurrence"], 2)
            self.assertEqual(summary["adjudication_overturn_rate"], 0.5)
            self.assertEqual(summary["review_cost_per_confirmed_defect"], 3.0)
            self.assertIsNone(summary["time_to_final_verdict_seconds"])
            self.assertIsNone(summary["missed_defect_classes"])

    def test_dismissal_is_not_counted_as_false_positive(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "h.db"
            run_dir = make_run(tmp, "r1", findings=[
                {"fingerprint": "c" * 64, "state": "dismissed", "severity": "low", "evidence": ""}])
            history.index_run(db, run_dir, "repo-x")
            summary = history.metrics_summary(db, "repo-x")
            self.assertEqual(summary["repeated_false_positives"], 0)
            self.assertIsNone(summary["adjudication_overturn_rate"])

    def test_v1_history_schema_migrates_additively(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "old.db"
            conn = sqlite3.connect(str(db))
            conn.execute("CREATE TABLE meta (schema_version INTEGER NOT NULL)")
            conn.execute("INSERT INTO meta VALUES (1)")
            conn.execute("CREATE TABLE runs (repo_id TEXT NOT NULL, report_sha256 TEXT NOT NULL,"
                         " plan_id TEXT, verdict TEXT, completed_at TEXT, counts_json TEXT,"
                         " usage_json TEXT, feedback_json TEXT,"
                         " PRIMARY KEY (repo_id, report_sha256))")
            conn.execute("INSERT INTO runs (repo_id, report_sha256, plan_id, verdict,"
                         " completed_at, counts_json, usage_json, feedback_json)"
                         " VALUES ('repo-x', 'oldsha', 'old-plan', 'PASS',"
                         " '2026-01-01T00:00:00+00:00', '{}', '{}', '{}')")
            conn.commit()
            conn.close()
            run_dir = make_run(tmp, "r1")
            history.index_run(db, run_dir, "repo-x")
            rows = history.recent(db, "repo-x")
            self.assertEqual(len(rows), 2)
            self.assertIn("metrics", {key for key in rows[0]})

    def test_cli_metrics_flag_reports_summary(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = make_run(Path(tmp) / "run1")
            db = Path(tmp) / "hist.db"
            history.index_run(db, run_dir, "repo-x")
            result = subprocess.run(
                [sys.executable, str(SCRIPTS / "review.py"), "history", "--db", str(db),
                 "--repo-id", "repo-x", "--metrics"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["runs"], 1)
        self.assertIn("repeated_false_positives", payload)

if __name__ == "__main__":
    unittest.main()
