"""V5 C4: supervisor-finalized receipts outside the worker."""

import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "skills" / "code-quality-gate" / "scripts"
sys.path.insert(0, str(SCRIPTS))


def load_module(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


receipts = load_module("receipts")
scanners = load_module("scanners")
store = load_module("store")


def completed_job():
    return {
        "id": "job-1",
        "plan_id": "plan-1",
        "snapshot_id": "snap-1",
        "policy_id": "policy-1",
        "tool": "gitleaks",
        "tool_version": "8.28.0",
        "image": "registry.local/reviewgate@sha256:" + "a" * 64,
        "context_sha256": "c" * 64,
        "config_sha256": "d" * 64,
        "inputs_inventory_sha256": "e" * 64,
        "authority": "test",
        "reviewer": "secret-scan",
        "started_at": "2026-01-01T00:00:00Z",
        "ended_at": "2026-01-01T00:00:01Z",
        "rules": {"allow": ["src/**"], "nested": {"level": 2}},
    }


def completed_result():
    return {"exit_code": 0, "stdout": b"log-bytes", "stderr": b"", "seconds": 0.5,
            "error": None,
            "artifacts": [{"kind": "log", "seq": 0, "data": b"log-bytes"}]}


def framed(payloads):
    lines = []
    for seq, (kind, data) in enumerate(payloads):
        lines.append(json.dumps({"kind": kind, "seq": seq,
                                 "payload": base64.b64encode(data).decode()}).encode())
    lines.append(json.dumps({"kind": "final", "seq": len(payloads), "payload": ""}).encode())
    return b"\n".join(lines) + b"\n"


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "run"
        self.root.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_finalize_and_verify_roundtrip(self):
        job, result = completed_job(), completed_result()
        receipt = receipts.finalize(self.root, job, result)
        receipts.verify_receipt(self.root, receipt, job)
        self.assertEqual(receipt["artifacts"][0]["reference"], "raw/jobs/job-1/log-0.bin")
        self.assertEqual((self.root / "raw/jobs/job-1/log-0.bin").read_bytes(), b"log-bytes")
        ledger = json.loads((self.root / "raw/jobs/job-1/ledger.json").read_text())
        self.assertEqual(ledger["job_id"], "job-1")
        self.assertEqual(ledger["receipt_sha256"], receipt["receipt_sha256"])

    def test_tampered_artifact_rejected(self):
        job, result = completed_job(), completed_result()
        receipt = receipts.finalize(self.root, job, result)
        (self.root / receipt["artifacts"][0]["reference"]).write_bytes(b"changed")
        with self.assertRaises(ValueError):
            receipts.verify_receipt(self.root, receipt, job)

    def test_duplicate_artifact_names_rejected(self):
        job = completed_job()
        result = completed_result()
        result["artifacts"].append({"kind": "log", "seq": 0, "data": b"again"})
        with self.assertRaises(ValueError):
            receipts.finalize(self.root, job, result)

    def test_traversal_kind_rejected(self):
        for kind in ("../evil", "a/b", "UPPER", ""):
            job = completed_job()
            result = completed_result()
            result["artifacts"] = [{"kind": kind, "seq": 0, "data": b"x"}]
            with self.assertRaises(ValueError, msg=kind):
                receipts.finalize(self.root, job, result)

    def test_forged_job_identity_rejected(self):
        job, result = completed_job(), completed_result()
        receipt = receipts.finalize(self.root, job, result)
        forged = dict(job, plan_id="other-plan")
        with self.assertRaises(ValueError):
            receipts.verify_receipt(self.root, receipt, forged)

    def test_altered_nested_rules_rejected(self):
        job, result = completed_job(), completed_result()
        receipt = receipts.finalize(self.root, job, result)
        altered = dict(job, rules={"allow": ["src/**"], "nested": {"level": 3}})
        with self.assertRaises(ValueError):
            receipts.verify_receipt(self.root, receipt, altered)

    def test_missing_producer_record_rejected(self):
        job, result = completed_job(), completed_result()
        receipt = receipts.finalize(self.root, job, result)
        (self.root / "raw/jobs/job-1/ledger.json").unlink()
        with self.assertRaises(ValueError):
            receipts.verify_receipt(self.root, receipt, job)

    def test_second_finalization_rejected(self):
        job, result = completed_job(), completed_result()
        receipts.finalize(self.root, job, result)
        with self.assertRaises(ValueError):
            receipts.finalize(self.root, job, result)

    def test_symlink_jobs_dir_rejected(self):
        if os.name != "nt":
            self.skipTest("junction variant is Windows-specific")
        jobs = self.root / "raw" / "jobs"
        jobs.parent.mkdir(parents=True)
        target = Path(self.tmp.name) / "elsewhere"
        target.mkdir()
        proc = subprocess.run(["cmd", "/c", "mklink", "/J", str(jobs), str(target)],
                              capture_output=True)
        if proc.returncode != 0:
            self.skipTest("could not create junction")
        with self.assertRaises(ValueError):
            receipts.finalize(self.root, completed_job(), completed_result())


class ScannerReceiptTests(unittest.TestCase):
    def test_scanner_worker_finalizes_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            run_dir = base / "run"
            run_dir.mkdir(parents=True)
            raw_dir = run_dir / "raw"
            raw_dir.mkdir()
            source = base / "src"
            source.mkdir()
            plan = {"plan_id": "plan-1", "snapshot_id": "snap-1", "policy_id": "policy-1"}
            policy = {"runtime": "/usr/bin/podman" if os.name != "nt" else "C:/podman/podman.exe",
                      "image": "registry.local/reviewgate@sha256:" + "a" * 64,
                      "network": "none", "uid": 1000,
                      "limits": {"memory": "1g", "cpus": "2", "pids": 128},
                      "bundle": str(source)}

            def fake_execute(job, worker_policy):
                return {"exit_code": 0, "stdout": framed([("log", b"scan-log")]),
                        "stderr": b"", "seconds": 0.1, "error": None,
                        "artifacts": [{"kind": "log", "seq": 0, "data": b"scan-log"}]}

            ctx = {"repo": source, "source": source, "run_dir": run_dir, "raw_dir": raw_dir,
                   "plan": plan, "versions": {}, "timeout": 60, "config": {},
                   "config_sha256": "d" * 64, "packet_sha256": "c" * 64,
                   "worker": policy, "scratch_dir": None, "execution_policy": None,
                   "canonical": lambda value: value}
            with mock.patch.object(scanners.worker, "execute", fake_execute), \
                    mock.patch.object(scanners, "run_process") as host_run:
                step = scanners.execute_scanner(
                    "secret-scan", "gitleaks",
                    ["gitleaks", "detect", "--report-path", str(raw_dir / "secret-scan.json")],
                    lambda data, source: [], ctx)
            self.assertEqual(host_run.call_count, 0)
            rec = step.get("receipt") or (step.get("data") or {}).get("receipt")
            self.assertIsNotNone(rec, step)
            self.assertEqual(rec["plan_id"], "plan-1")
            self.assertTrue((run_dir / rec["reference"]).is_file())
            entry = store.manifest_entry(step)
            self.assertEqual(entry["receipt_sha256"], rec["sha256"])
            receipts.verify_receipt(run_dir, json.loads((run_dir / rec["reference"]).read_text()),
                                    {"plan_id": "plan-1", "snapshot_id": "snap-1"})


class AttesterReceiptTests(unittest.TestCase):
    def _fabricated_run(self, base):
        run_guard = load_module("run_guard")
        run_dir = base / "run"
        run_dir.mkdir(parents=True)
        plan = {"plan_id": "plan-1", "snapshot_id": "snap-1", "policy_id": "policy-1",
                "mode": "STANDARD", "paths": ["src/x.py"], "required_checks": [],
                "suggested_checks": [], "independent_boundaries": []}
        (run_dir / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
        job = completed_job()
        receipt = receipts.finalize(run_dir, job, completed_result())
        rec = {"reference": "raw/jobs/job-1/receipt.json", "sha256": receipt["receipt_sha256"],
               "job_id": "job-1", "plan_id": "plan-1", "snapshot_id": "snap-1",
               "policy_id": "policy-1", "tool": "gitleaks", "image": job["image"],
               "context_sha256": job["context_sha256"], "config_sha256": job["config_sha256"]}
        state = {"config_source": "explicit",
                 "execution_manifest": {"secret-scan": {
                     "tool": "gitleaks", "tool_version": "8.28.0",
                     "config_sha256": job["config_sha256"],
                     "receipt_reference": "raw/jobs/job-1/receipt.json",
                     "receipt_sha256": receipt["receipt_sha256"],
                     "receipt_policy_id": "policy-1", "receipt_image": job["image"],
                     "receipt_context_sha256": job["context_sha256"],
                     "receipt_config_sha256": job["config_sha256"]}},
                 "steps": {"secret-scan": {"id": "secret-scan", "tool": "gitleaks",
                                           "data": {"receipt": rec}}}}
        (run_dir / "state.json").write_text(json.dumps(state), encoding="utf-8")
        (run_dir / "raw").mkdir(exist_ok=True)
        (run_dir / "raw" / "secret-scan.json").write_bytes(b"[]")
        report = {"plan_id": "plan-1", "snapshot_id": "snap-1", "verdict": "PASS",
                  "findings": [], "checks": [{"id": "secret-scan",
                                               "execution": {"reference": "raw/secret-scan.json",
                                                             "tool": "gitleaks",
                                                             "tool_version": "8.28.0",
                                                             "outcome": "passed",
                                                             "artifacts": [{"reference": "raw/secret-scan.json",
                                                                            "sha256": hashlib.sha256(b"[]").hexdigest()}]}}],
                  "reviews": []}
        (run_dir / "report.json").write_text(json.dumps(report), encoding="utf-8")
        run_guard.publish_final(run_dir, state)
        return run_dir

    def _attest(self, run_dir, *extra):
        key_env = dict(os.environ, GATE_ATTESTATION_KEY="fixture-key")
        return subprocess.run(
            [sys.executable, str(SCRIPTS / "attest-report.py"), str(run_dir / "report.json"),
             "--run-dir", str(run_dir), "--repo", str(run_dir),
             "--issuer", "test-issuer", *extra],
            capture_output=True, text=True, env=key_env)

    def test_attester_rejects_tampered_receipt_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = self._fabricated_run(Path(tmp))
            tampered = self._attest(run_dir)
            self.assertEqual(tampered.returncode, 0, tampered.stdout + tampered.stderr)
            (run_dir / "raw/jobs/job-1/log-0.bin").write_bytes(b"changed")
            refused = self._attest(run_dir)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("receipt", (refused.stdout + refused.stderr).lower())

    def test_attester_refuses_accept_unvalidated_for_receipt_bound_step(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = self._fabricated_run(Path(tmp))
            refused = self._attest(run_dir, "--accept-unvalidated", "raw/jobs/job-1/log-0.bin")
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("receipt", (refused.stdout + refused.stderr).lower())

    def test_attester_rejects_coherent_receipt_forgery(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = self._fabricated_run(Path(tmp))
            doc_path = run_dir / "raw/jobs/job-1/receipt.json"
            doc = json.loads(doc_path.read_text(encoding="utf-8"))
            doc["tool"] = "evil-tool"
            doc["image"] = "evil@sha256:" + "b" * 64
            forged = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
            doc_path.write_bytes(forged)
            ledger = {"job_id": "job-1",
                      "receipt_sha256": hashlib.sha256(forged).hexdigest()}
            (run_dir / "raw/jobs/job-1/ledger.json").write_text(
                json.dumps(ledger, sort_keys=True), encoding="utf-8")
            state = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
            rec = state["steps"]["secret-scan"]["data"]["receipt"]
            rec.update({"tool": "evil-tool", "image": doc["image"],
                        "sha256": ledger["receipt_sha256"]})
            (run_dir / "state.json").write_text(json.dumps(state), encoding="utf-8")
            refused = self._attest(run_dir)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("receipt", (refused.stdout + refused.stderr).lower())

    def test_attester_rejects_deleted_or_tampered_receipt_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = self._fabricated_run(Path(tmp))
            state_path = run_dir / "state.json"
            state = json.loads(state_path.read_text(encoding="utf-8"))
            state["steps"]["secret-scan"]["data"] = {}
            state_path.write_text(json.dumps(state), encoding="utf-8")
            refused = self._attest(run_dir)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("receipt", (refused.stdout + refused.stderr).lower())
            run_dir2 = self._fabricated_run(Path(tmp) / "second")
            state2 = json.loads((run_dir2 / "state.json").read_text(encoding="utf-8"))
            state2["steps"]["secret-scan"]["data"]["receipt"]["sha256"] = "0" * 64
            (run_dir2 / "state.json").write_text(json.dumps(state2), encoding="utf-8")
            refused2 = self._attest(run_dir2)
            self.assertNotEqual(refused2.returncode, 0)
            self.assertIn("receipt", (refused2.stdout + refused2.stderr).lower())

    def test_attester_refuses_accept_unvalidated_by_execution_reference(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = self._fabricated_run(Path(tmp))
            refused = self._attest(run_dir, "--accept-unvalidated", "secret-scan")
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("receipt", (refused.stdout + refused.stderr).lower())


if __name__ == "__main__":
    unittest.main()
