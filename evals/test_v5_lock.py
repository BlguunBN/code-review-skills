import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent / "skills" / "code-quality-gate" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import run_guard  # noqa: E402
from review_findings import write_json  # noqa: E402


def _fabricated_run(run_dir):
    run_dir.mkdir(parents=True, exist_ok=True)
    write_json(run_dir / "plan.json", {"plan_id": "p1", "snapshot_id": "s1", "strict": False})
    state = {"steps": {}, "execution_manifest": None, "config_source": "explicit"}
    write_json(run_dir / "state.json", state)
    report = {"version": 2, "plan_id": "p1", "snapshot_id": "s1", "verdict": "INCOMPLETE",
              "checks": [], "reviews": [], "findings": []}
    write_json(run_dir / "report.json", report)
    return state


HOLDER = (
    "import os, sys, time\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "import run_guard\n"
    "run_guard.exclusive(sys.argv[2]).__enter__()\n"
    "open(sys.argv[3], 'w').write('ready')\n"
    "mode = sys.argv[4]\n"
    "time.sleep(30) if mode == 'hold' else os._exit(3)\n"
)


def _wait_ready(marker, proc, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if marker.exists():
            return
        if proc.poll() is not None:
            break
        time.sleep(0.05)
    raise AssertionError("lock holder did not become ready")


class ExclusiveTests(unittest.TestCase):
    def test_nested_exclusive_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            with run_guard.exclusive(run_dir):
                with self.assertRaises(ValueError):
                    with run_guard.exclusive(run_dir):
                        pass

    def test_separate_process_contention_then_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            marker = Path(tmp) / "ready"
            proc = subprocess.Popen([sys.executable, "-c", HOLDER, str(SCRIPTS), str(run_dir),
                                     str(marker), "hold"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                _wait_ready(marker, proc)
                with self.assertRaises(ValueError):
                    with run_guard.exclusive(run_dir):
                        pass
            finally:
                proc.terminate()
                proc.wait(timeout=10)
            with run_guard.exclusive(run_dir):
                pass

    def test_abrupt_termination_releases_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            marker = Path(tmp) / "ready"
            proc = subprocess.run([sys.executable, "-c", HOLDER, str(SCRIPTS), str(run_dir),
                                   str(marker), "exit"],
                                  timeout=60, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 3, proc.stderr)
            self.assertTrue(marker.exists())
            with run_guard.exclusive(run_dir):
                pass

    def test_symlinked_run_root_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "real"
            target.mkdir()
            link = Path(tmp) / "link"
            if os.name == "nt":
                made = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)],
                                      capture_output=True, text=True)
                if made.returncode != 0:
                    made = subprocess.run(["cmd", "/c", "mklink", "/D", str(link), str(target)],
                                          capture_output=True, text=True)
                if made.returncode != 0:
                    self.skipTest("cannot create directory link on this host")
            else:
                os.symlink(target, link)
            with self.assertRaises(ValueError):
                with run_guard.exclusive(link):
                    pass


class FinalMarkerTests(unittest.TestCase):
    def test_publish_require_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            state = _fabricated_run(run_dir)
            with self.assertRaises(ValueError):
                run_guard.require_final(run_dir)
            run_guard.publish_final(run_dir, state)
            marker = run_guard.require_final(run_dir)
            self.assertEqual(marker["plan_id"], "p1")
            self.assertEqual(marker["snapshot_id"], "s1")

            report_path = run_dir / "report.json"
            original = report_path.read_bytes()
            report_path.write_bytes(original + b" ")
            with self.assertRaises(ValueError):
                run_guard.require_final(run_dir)
            report_path.write_bytes(original)

            state["execution_manifest"] = {"secret-scan": {"outcome": "passed"}}
            write_json(run_dir / "state.json", state)
            with self.assertRaises(ValueError):
                run_guard.require_final(run_dir)

            run_guard.publish_final(run_dir, state)
            run_guard.require_final(run_dir)

            state["config_source"] = "candidate-proposed"
            write_json(run_dir / "state.json", state)
            with self.assertRaises(ValueError):
                run_guard.require_final(run_dir)
            state["config_source"] = "explicit"
            write_json(run_dir / "state.json", state)
            run_guard.require_final(run_dir)

            run_guard.invalidate_final(run_dir)
            with self.assertRaises(ValueError):
                run_guard.require_final(run_dir)


class DispatchAndAttesterTests(unittest.TestCase):
    def _cli(self, *args, cwd):
        return subprocess.run([sys.executable, str(SCRIPTS / "review.py"), *args],
                              capture_output=True, text=True, cwd=str(cwd), timeout=120)

    def test_dispatch_refuses_locked_run_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            run_dir.mkdir()
            with run_guard.exclusive(run_dir):
                proc = self._cli("assemble", "--run-dir", str(run_dir), cwd=tmp)
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn("locked", proc.stderr)

    def test_attester_requires_final_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            state = _fabricated_run(run_dir)
            run_guard.publish_final(run_dir, state)
            report_path = run_dir / "report.json"
            original = report_path.read_bytes()

            def attest():
                return subprocess.run(
                    [sys.executable, str(SCRIPTS / "attest-report.py"), str(report_path),
                     "--run-dir", str(run_dir), "--issuer", "tester"],
                    capture_output=True, text=True, cwd=tmp, timeout=120)

            proc = attest()
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["issuer"], "tester")

            report_path.write_bytes(original + b" ")
            self.assertEqual(attest().returncode, 2)
            report_path.write_bytes(original)

            (run_dir / "final.json").unlink()
            proc = attest()
            self.assertEqual(proc.returncode, 2)
            self.assertIn("final", proc.stderr)


if __name__ == "__main__":
    unittest.main()
