import copy
import hashlib
import os
import subprocess
import json
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "code-quality-gate" / "scripts"
sys.path.insert(0, str(SCRIPTS))
ATTEST = SCRIPTS / "attest-report.py"

import db_evidence
import review_findings
import receipts
import run_guard
import scanners
import store
import worker


def valid_database_proof():
    instance = uuid.uuid4().hex
    proof = {
        "instance_id": instance,
        "image": "registry.local/reviewgate-db@sha256:" + "a" * 64,
        "tools": {"test": "b" * 64, "exporter": "c" * 64},
        "migrations": ["001_init.sql", "002_policies.sql"],
        "schema_before": "e" * 64,
        "schema_after": "f" * 64,
        "assertions": [
            {"name": "same_tenant_read", "scenario": "same-tenant", "outcome": "allowed", "role": "app_test"},
            {"name": "cross_tenant_read", "scenario": "cross-tenant", "outcome": "denied", "role": "app_test"},
            {"name": "unauthenticated_read", "scenario": "unauthenticated", "outcome": "denied", "role": "anonymous"},
        ],
        "roles": {"test": "app_test", "schema_owner": "migrator", "exporter": "schema_exporter",
                      "unauthenticated": "anonymous"},
        "project_ref": None,
    }
    return proof, copy.deepcopy(proof)


def valid_policy():
    return {
        "bundle": "/operator/bundle",
        "image": "registry.local/reviewgate-db@sha256:" + "a" * 64,
        "database_tools": {"test": "b" * 64, "exporter": "c" * 64},
        "schema_before": "e" * 64,
        "schema_after": "f" * 64,
        "versions": {},
    }


class VerifyDatabaseTests(unittest.TestCase):

    def test_valid_proof_verifies(self):
        proof, expected = valid_database_proof()
        db_evidence.verify_database(proof, expected)

    def test_schema_drift_rejected(self):
        proof, expected = valid_database_proof()
        proof["schema_after"] = "0" * 64
        with self.assertRaises(ValueError):
            db_evidence.verify_database(proof, expected)

    def test_skipped_assertion_rejected(self):
        proof, expected = valid_database_proof()
        proof["assertions"][1]["outcome"] = "skipped"
        with self.assertRaises(ValueError):
            db_evidence.verify_database(proof, expected)

    def test_staff_only_execution_rejected(self):
        proof, expected = valid_database_proof()
        proof["roles"]["test"] = proof["roles"]["schema_owner"]
        with self.assertRaises(ValueError):
            db_evidence.verify_database(proof, expected)

    def test_missing_tool_pin_rejected(self):
        proof, expected = valid_database_proof()
        proof["tools"]["test"] = None
        with self.assertRaises(ValueError):
            db_evidence.verify_database(proof, expected)

    def test_swapped_instance_rejected(self):
        proof, expected = valid_database_proof()
        proof["instance_id"] = uuid.uuid4().hex
        with self.assertRaises(ValueError):
            db_evidence.verify_database(proof, expected)

    def test_linked_project_rejected(self):
        proof, expected = valid_database_proof()
        proof["project_ref"] = "production-ref"
        with self.assertRaises(ValueError):
            db_evidence.verify_database(proof, expected)
        proof, expected = valid_database_proof()
        proof["dsn"] = "postgres://db.internal:5432/app"
        with self.assertRaises(ValueError):
            db_evidence.verify_database(proof, expected)

    def test_reordered_migrations_rejected(self):
        proof, expected = valid_database_proof()
        proof["migrations"] = list(reversed(proof["migrations"]))
        with self.assertRaises(ValueError):
            db_evidence.verify_database(proof, expected)


    def test_missing_assertion_kind(self):
        proof, expected = valid_database_proof()
        proof["assertions"] = [a for a in proof["assertions"] if a["name"] != "cross_tenant_read"]
        with self.assertRaises(db_evidence.ProofError) as caught:
            db_evidence.verify_database(proof, expected)
        self.assertEqual(caught.exception.kind, "missing")

    def test_service_role_denied(self):
        proof, expected = valid_database_proof()
        proof["roles"]["test"] = "service_role"
        expected["roles"]["test"] = "service_role"
        with self.assertRaises(ValueError):
            db_evidence.verify_database(proof, expected)

    def test_wrong_assertion_role(self):
        proof, expected = valid_database_proof()
        proof["assertions"][1]["role"] = "migrator"
        with self.assertRaises(ValueError):
            db_evidence.verify_database(proof, expected)


    def test_weakened_expected_assertions_rejected(self):
        proof, expected = valid_database_proof()
        expected["assertions"] = [expected["assertions"][0]]
        with self.assertRaises(ValueError):
            db_evidence.verify_database(proof, expected)


class DatabaseJobTests(unittest.TestCase):

    def test_job_orders_migrations_and_pins_expected(self):
        plan = {"paths": ["supabase/migrations/002_policies.sql", "src/app.ts",
                          "supabase/migrations/001_init.sql"]}
        job = db_evidence.database_job(plan, valid_policy())
        self.assertEqual(job["migrations"], ["001_init.sql", "002_policies.sql"])
        self.assertEqual(job["expected"]["migrations"], job["migrations"])
        self.assertTrue(job["destroy"])
        scenarios = {(a["scenario"], a["outcome"]) for a in job["expected"]["assertions"]}
        self.assertEqual(scenarios, {("same-tenant", "allowed"), ("cross-tenant", "denied"),
                                     ("unauthenticated", "denied")})

    def test_job_requires_pins(self):
        policy = valid_policy()
        del policy["database_tools"]
        with self.assertRaises(ValueError):
            db_evidence.database_job({"paths": []}, policy)
        policy = valid_policy()
        policy["image"] = "registry.local/reviewgate-db:latest"
        with self.assertRaises(ValueError):
            db_evidence.database_job({"paths": ["supabase/migrations/001_init.sql"]}, policy)


    def test_migrations_traversal_rejected(self):
        policy = valid_policy()
        policy["migrations"] = ["../../etc/passwd.sql", "sub/001.sql", ""]
        with self.assertRaises(ValueError):
            db_evidence.database_job({"paths": []}, policy)

    def test_policy_migrations_sorted(self):
        policy = valid_policy()
        policy["migrations"] = ["002_policies.sql", "001_init.sql"]
        job = db_evidence.database_job({"paths": []}, policy)
        self.assertEqual(job["migrations"], ["001_init.sql", "002_policies.sql"])

    def test_project_ref_policy_rejected(self):
        policy = valid_policy()
        policy["project_ref"] = "prod-ref"
        with self.assertRaisesRegex(ValueError, "linked projects"):
            db_evidence.database_job({"paths": ["supabase/migrations/001_init.sql"]}, policy)

    def test_policy_from_config_propagates_db_pins(self):
        image = "registry.local/reviewgate-db@sha256:" + "a" * 64
        config = {"worker": {"runtime": "/usr/bin/podman", "image": image, "uid": 1000,
                             "limits": {"memory": "1g", "cpus": "2", "pids": 128},
                             "database_tools": {"test": "b" * 64, "exporter": "c" * 64},
                             "schema_before": "e" * 64, "schema_after": "f" * 64,
                             "migrations": ["001_init.sql"], "roles": {"test": "app_test"},
                             "harness": "/opt/reviewgate/database-harness"},
                  "v5": {"bundle": "/operator/bundle"}}
        policy = worker.policy_from_config(config)
        self.assertEqual(policy["database_tools"], {"test": "b" * 64, "exporter": "c" * 64})
        self.assertEqual(policy["schema_before"], "e" * 64)
        self.assertEqual(policy["schema_after"], "f" * 64)
        self.assertEqual(policy["migrations"], ["001_init.sql"])
        self.assertEqual(policy["roles"], {"test": "app_test"})
        self.assertEqual(policy["harness"], "/opt/reviewgate/database-harness")

    def test_database_job_passes_worker_validation(self):
        job = db_evidence.database_job(
            {"paths": ["supabase/migrations/001_init.sql", "supabase/migrations/002_policies.sql"]},
            valid_policy())
        argv = worker.build_argv(dict(job, scratch="/tmp/rg-scratch", timeout=600, tools=[]),
                                 {"runtime": "/usr/bin/podman", "image": job["image"], "uid": 1000,
                                  "runtime_sha256": "b" * 64, "runtime_version": "test",
                                  "image_config_sha256": "c" * 64,
                                  "entrypoint_sha256": {"capture": "d" * 64, "execute": "e" * 64},
                                  "mount_roots": {"bundle": "/operator", "tools": ["/opt/tools"],
                                                  "scratch": "/tmp"},
                                  "limits": {"memory": "1g", "cpus": "2", "pids": 128},
                                  "entrypoints": {"capture": "/opt/reviewgate/capture",
                                                  "execute": "/opt/reviewgate/run"},
                                  "bundle": "/operator/bundle"})
        self.assertIn("--network=none", argv)
        self.assertIn("--read-only", argv)


    def test_policy_from_config_project_ref_rejected(self):
        policy = worker.policy_from_config({
            "worker": {"runtime": "/usr/bin/podman",
                       "image": "registry.local/reviewgate-db@sha256:" + "a" * 64,
                       "uid": 1000, "limits": {"memory": "1g", "cpus": "2", "pids": 128},
                       "database_tools": {"test": "b" * 64, "exporter": "c" * 64},
                       "schema_before": "e" * 64, "schema_after": "f" * 64,
                       "migrations": ["001_init.sql"], "roles": {"test": "app_test"},
                       "harness": "/opt/reviewgate/database-harness", "project_ref": "prod-ref"},
            "v5": {"bundle": "/operator/bundle"}})
        self.assertEqual(policy["project_ref"], "prod-ref")
        with self.assertRaises(ValueError) as caught:
            db_evidence.database_job({"paths": ["supabase/migrations/001_init.sql"]}, policy)
        self.assertIn("linked projects", str(caught.exception))


class ScannerDatabaseTests(unittest.TestCase):

    def _ctx(self, tmp, policy):
        run_dir = Path(tmp) / "run"
        raw_dir = run_dir / "raw"
        raw_dir.mkdir(parents=True)
        return {
            "repo": Path(tmp), "source": Path(tmp), "run_dir": run_dir, "raw_dir": raw_dir,
            "config": {}, "versions": {"supabase": "2.0.0"}, "timeout": 600,
            "config_sha256": "d" * 64, "packet_sha256": "c" * 64,
            "implementation_sha256": "e" * 64, "worker": policy,
            "plan": {"plan_id": "plan-1", "snapshot_id": "snap-1", "policy_id": "policy-1",
                     "paths": ["supabase/migrations/002_policies.sql", "supabase/migrations/001_init.sql"]},
        }

    def _execute(self, proof):
        def fake(job, policy):
            expected = job["expected"]
            doc = copy.deepcopy(proof) if proof is not None else copy.deepcopy(expected)
            if proof is None:
                doc.pop("assertions", None)
            # Align proof pins to the job's fresh instance/schema pins.
            doc["instance_id"] = expected["instance_id"]
            doc["image"] = expected["image"]
            doc["tools"] = expected["tools"]
            doc["migrations"] = expected["migrations"]
            doc["schema_before"] = expected["schema_before"]
            doc["schema_after"] = expected["schema_after"]
            if proof is not None:
                doc["assertions"] = copy.deepcopy(proof["assertions"])
                doc["roles"] = copy.deepcopy(proof["roles"])
                doc["project_ref"] = proof.get("project_ref")
            artifacts = [] if proof is None else [
                {"kind": "database-proof", "seq": 0, "data": json.dumps(doc).encode("utf-8")}]
            return {"exit_code": 0, "stdout": b"ok", "stderr": b"", "seconds": 0.1,
                    "error": None, "artifacts": artifacts}
        return fake

    def test_verified_proof_passes_and_binds(self):
        proof, _ = valid_database_proof()
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, valid_policy())
            with mock.patch.object(scanners.worker, "execute", self._execute(proof)):
                with mock.patch.object(scanners, "run_process") as host:
                    step = scanners.execute_scanner(
                        "database-policy-tests", "supabase", ["supabase", "test", "db"],
                        None, ctx)
            host.assert_not_called()
            self.assertEqual(step["outcome"], "passed")
            data = step
            self.assertTrue(data["database_proof_sha256"])
            self.assertTrue(data["database_proof_reference"].startswith("raw/jobs/"))
            entry = store.manifest_entry(step)
            self.assertEqual(entry["database_proof_sha256"], data["database_proof_sha256"])
            self.assertTrue(entry["database_expected_sha256"])

    def test_unauthorized_access_fails(self):
        proof, _ = valid_database_proof()
        proof["assertions"][1]["outcome"] = "allowed"
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, valid_policy())
            with mock.patch.object(scanners.worker, "execute", self._execute(proof)):
                with mock.patch.object(scanners, "run_process") as host:
                    step = scanners.execute_scanner(
                        "database-policy-tests", "supabase", ["supabase", "test", "db"],
                        None, ctx)
            host.assert_not_called()
            self.assertEqual(step["outcome"], "findings")
            self.assertIn("database-policy-unauthorized-access", json.dumps(step))
            review_findings.gate.validate_finding(step["findings"][0])
            self.assertTrue(store.manifest_entry(step)["database_proof_sha256"])
            self.assertEqual(step["raw_count"], 1)

    def test_missing_proof_is_error_not_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, valid_policy())
            with mock.patch.object(scanners.worker, "execute", self._execute(None)):
                with mock.patch.object(scanners, "run_process") as host:
                    step = scanners.execute_scanner(
                        "database-policy-tests", "supabase", ["supabase", "test", "db"],
                        None, ctx)
            host.assert_not_called()
            self.assertEqual(step["outcome"], "error")
            self.assertIn("database proof missing or invalid", step["status_note"])

    def test_missing_assertion_is_error_not_fail(self):
        proof, _ = valid_database_proof()
        proof["assertions"].pop(1)
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, valid_policy())
            with mock.patch.object(scanners.worker, "execute", self._execute(proof)), \
                    mock.patch.object(scanners, "run_process") as host:
                step = scanners.execute_scanner(
                    "database-policy-tests", "supabase", ["supabase", "test", "db"], None, ctx)
            host.assert_not_called()
            self.assertEqual(step["outcome"], "error")
            self.assertIn("database proof missing or invalid", step["status_note"])
            self.assertEqual(step.get("findings"), [])

    def test_same_tenant_denied_fails(self):
        proof, _ = valid_database_proof()
        proof["assertions"][0]["outcome"] = "denied"
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, valid_policy())
            with mock.patch.object(scanners.worker, "execute", self._execute(proof)), \
                    mock.patch.object(scanners, "run_process") as host:
                step = scanners.execute_scanner(
                    "database-policy-tests", "supabase", ["supabase", "test", "db"], None, ctx)
            host.assert_not_called()
            self.assertEqual(step["outcome"], "findings")
            self.assertIn("database-policy-access-denied", json.dumps(step))
            review_findings.gate.validate_finding(step["findings"][0])

    def test_db_job_json_written(self):
        proof, _ = valid_database_proof()
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, valid_policy())
            with mock.patch.object(scanners.worker, "execute", self._execute(proof)), \
                    mock.patch.object(scanners, "run_process") as host:
                step = scanners.execute_scanner(
                    "database-policy-tests", "supabase", ["supabase", "test", "db"], None, ctx)
            host.assert_not_called()
            self.assertEqual(step["outcome"], "passed")
            self.assertTrue((ctx["run_dir"] / "v5-scratch" / "database-policy-tests" / "db-job.json").is_file())

    def test_multiple_proof_artifacts_is_error(self):
        proof, _ = valid_database_proof()
        base_fake = self._execute(proof)

        def fake2(job, policy):
            result = base_fake(job, policy)
            result["artifacts"] = result["artifacts"] + [dict(result["artifacts"][0], seq=1)]
            return result

        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, valid_policy())
            with mock.patch.object(scanners.worker, "execute", fake2), \
                    mock.patch.object(scanners, "run_process") as host:
                step = scanners.execute_scanner(
                    "database-policy-tests", "supabase", ["supabase", "test", "db"], None, ctx)
            host.assert_not_called()
            self.assertEqual(step["outcome"], "error")
            self.assertIn("multiple", step["status_note"])


    def test_custom_argv_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            ctx = self._ctx(tmp, valid_policy())
            fake = mock.Mock(side_effect=self._execute(valid_database_proof()[0]))
            with mock.patch.object(scanners.worker, "execute", fake), \
                    mock.patch.object(scanners, "run_process") as run_process:
                step = scanners.execute_scanner("database-policy-tests", "supabase",
                                                 ["evil-tool", "--pwn"], None, ctx)
            self.assertEqual(step["outcome"], "error")
            self.assertIn("overrides are rejected", step["status_note"])
            fake.assert_not_called()
            run_process.assert_not_called()


class AttesterDatabaseTests(unittest.TestCase):
    def _fabricated_db_run(self, tmp, mutate=None, db_outcome="passed", with_finding=False,
                           downgrade_finding=False, db_artifacts_empty=False,
                           check_id="database-policy-tests",
                           db_reference="database-policy-tests/run-1"):
        run_dir = Path(tmp)
        (run_dir / "raw").mkdir(parents=True, exist_ok=True)
        proof, expected = valid_database_proof()
        if mutate is not None:
            mutate(proof)
        proof_bytes = json.dumps(proof, sort_keys=True).encode("utf-8")
        fin1 = receipts.finalize(
            run_dir,
            {"id": "job-1", "plan_id": "plan-1", "snapshot_id": "snap-1", "policy_id": "policy-1",
             "tool": "gitleaks", "tool_version": "8.28.0",
             "image": "registry.local/reviewgate@sha256:" + "a" * 64,
             "context_sha256": "c" * 64, "config_sha256": "d" * 64},
            {"exit_code": 0, "stdout": b"ok", "stderr": b"", "seconds": 0.1, "error": None,
             "artifacts": [{"kind": "log", "seq": 0, "data": b"ok"}]})
        fin2 = receipts.finalize(
            run_dir,
            {"id": "database-policy-tests", "plan_id": "plan-1", "snapshot_id": "snap-1",
             "policy_id": "policy-1", "tool": "supabase", "tool_version": "2.0.0",
             "image": proof["image"], "context_sha256": "c" * 64, "config_sha256": "d" * 64,
             "reviewer": "database-policy-tests"},
            {"exit_code": 0, "stdout": b"ok", "stderr": b"", "seconds": 0.1, "error": None,
             "artifacts": [{"kind": "database-proof", "seq": 0, "data": proof_bytes}]})

        def rec(jid, fin, tool, image):
            return {"reference": f"raw/jobs/{jid}/receipt.json", "sha256": fin["receipt_sha256"],
                    "job_id": jid, "plan_id": "plan-1", "snapshot_id": "snap-1",
                    "policy_id": "policy-1", "tool": tool, "image": image,
                    "context_sha256": "c" * 64, "config_sha256": "d" * 64}

        img1 = "registry.local/reviewgate@sha256:" + "a" * 64
        rec1 = rec("job-1", fin1, "gitleaks", img1)
        rec2 = rec("database-policy-tests", fin2, "supabase", proof["image"])
        expected_sha = hashlib.sha256(
            json.dumps(expected, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        proof_sha = hashlib.sha256(proof_bytes).hexdigest()
        manifest = {
            "secret-scan": {"tool": "gitleaks", "tool_version": "8.28.0", "config_sha256": "d" * 64,
                            "receipt_reference": rec1["reference"], "receipt_sha256": fin1["receipt_sha256"],
                            "receipt_policy_id": "policy-1", "receipt_image": img1,
                            "receipt_context_sha256": "c" * 64, "receipt_config_sha256": "d" * 64},
            check_id: {
                "tool": "supabase", "tool_version": "2.0.0", "config_sha256": "d" * 64,
                "receipt_reference": rec2["reference"], "receipt_sha256": fin2["receipt_sha256"],
                "receipt_policy_id": "policy-1", "receipt_image": proof["image"],
                "receipt_context_sha256": "c" * 64, "receipt_config_sha256": "d" * 64,
                "database_proof_sha256": proof_sha, "database_expected_sha256": expected_sha}}
        state = {"config_source": "explicit", "execution_manifest": manifest,
                 "steps": {"secret-scan": {"id": "secret-scan", "tool": "gitleaks", "data": {"receipt": rec1}},
                           check_id: {
                               "database_proof_sha256": proof_sha,
                               "database_proof_reference": "raw/jobs/database-policy-tests/database-proof-0.bin",
                               "database_expected": expected, "receipt": rec2}}}
        (run_dir / "plan.json").write_text(json.dumps({"plan_id": "plan-1", "snapshot_id": "snap-1"}), encoding="utf-8")
        (run_dir / "state.json").write_text(json.dumps(state), encoding="utf-8")
        (run_dir / "raw" / "secret-scan.json").write_bytes(b"[]")
        _finding = None
        if with_finding:
            _finding = review_findings.make_finding(
                "database-policy-unauthorized-access", "supabase/migrations", "cross_tenant_read", 1,
                title="Disposable database assertion violated: cross_tenant_read",
                impact="Cross-tenant or unauthenticated database access was allowed by policy.",
                evidence="Disposable database proof assertion cross_tenant_read violated its expected outcome.",
                remediation="Fix the row-level security policy or grants and re-run the disposable database proof.",
                severity="high", category="security", source="database-policy-tests")
            _finding["state"] = "confirmed"
            if downgrade_finding:
                _finding["state"] = "refuted"
                _finding["severity"] = "info"
                _finding["blocking"] = False
        report = {"plan_id": "plan-1", "snapshot_id": "snap-1",
                  "verdict": "FAIL" if _finding else "PASS",
                  "findings": [_finding] if _finding else [],
                  "checks": [{"id": "secret-scan",
                              "execution": {"reference": "raw/secret-scan.json", "tool": "gitleaks",
                                            "tool_version": "8.28.0", "outcome": "passed",
                                            "artifacts": [{"reference": "raw/secret-scan.json",
                                                           "sha256": hashlib.sha256(b"[]").hexdigest()}]}},
                             {"id": check_id,
                              "finding_refs": [_finding["fingerprint"]] if _finding else [],
                              "execution": {"reference": db_reference, "tool": "supabase",
                                            "tool_version": "2.0.0", "outcome": db_outcome,
                                            "artifacts": ([] if db_artifacts_empty else [{"reference": "raw/jobs/database-policy-tests/database-proof-0.bin",
                                                           "sha256": proof_sha}])}}],
                  "reviews": []}
        (run_dir / "report.json").write_text(json.dumps(report), encoding="utf-8")
        run_guard.publish_final(run_dir, state)
        return run_dir, proof_bytes

    def _attest(self, run_dir):
        return subprocess.run(
            [sys.executable, str(ATTEST), str(run_dir / "report.json"), "--run-dir", str(run_dir),
             "--repo", str(run_dir), "--issuer", "test-issuer"],
            capture_output=True, text=True, env={**os.environ, "GATE_ATTESTATION_KEY": "fixture-key"})

    def test_attester_accepts_db_receipt_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir, _ = self._fabricated_db_run(tmp)
            result = self._attest(run_dir)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("database-policy-tests/run-1", result.stdout + result.stderr)

    def test_attester_rejects_planted_proof_reference(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir, proof_bytes = self._fabricated_db_run(tmp)
            state = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
            state["steps"]["database-policy-tests"]["database_proof_reference"] = "raw/planted.json"
            (run_dir / "state.json").write_text(json.dumps(state), encoding="utf-8")
            (run_dir / "raw" / "planted.json").write_bytes(proof_bytes)
            result = self._attest(run_dir)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("database", (result.stdout + result.stderr).lower())

    def test_attester_rejects_tampered_proof_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir, _ = self._fabricated_db_run(tmp)
            (run_dir / "raw" / "jobs" / "database-policy-tests" / "database-proof-0.bin").write_bytes(b"tampered")
            result = self._attest(run_dir)
            self.assertNotEqual(result.returncode, 0)


    def test_attester_rejects_unauthorized_proof_with_pass_outcome(self):
        def mutate(proof):
            proof["assertions"][1] = dict(proof["assertions"][1], outcome="allowed")

        with tempfile.TemporaryDirectory() as tmp:
            run_dir, _ = self._fabricated_db_run(tmp, mutate=mutate)
            result = self._attest(run_dir)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("database", (result.stdout + result.stderr).lower())


    def test_attester_accepts_unauthorized_fail_run(self):
        def mutate(proof):
            proof["assertions"][1] = dict(proof["assertions"][1], outcome="allowed")

        with tempfile.TemporaryDirectory() as tmp:
            run_dir, _ = self._fabricated_db_run(tmp, mutate=mutate, db_outcome="findings", with_finding=True)
            result = self._attest(run_dir)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("database-policy-tests/run-1", result.stdout + result.stderr)


    def test_attester_rejects_downgraded_finding(self):
        def mutate(proof):
            proof["assertions"][1] = dict(proof["assertions"][1], outcome="allowed")

        with tempfile.TemporaryDirectory() as tmp:
            run_dir, _ = self._fabricated_db_run(
                tmp, mutate=mutate, db_outcome="findings", with_finding=True, downgrade_finding=True)
            result = self._attest(run_dir)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("database", (result.stdout + result.stderr).lower())

    def test_attester_rejects_zero_artifact_db_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir, _ = self._fabricated_db_run(tmp, db_artifacts_empty=True)
            result = self._attest(run_dir)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("database-policy-tests/run-1", result.stdout + result.stderr)


    def test_attester_rejects_reserved_check_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir, _ = self._fabricated_db_run(tmp, check_id="v5-challenge")
            result = self._attest(run_dir)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("reserved", (result.stdout + result.stderr).lower())


    def test_attester_rejects_reserved_reference_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir, _ = self._fabricated_db_run(
                tmp, db_reference="v5-challenge/run-1")
            result = self._attest(run_dir)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("reserved", (result.stdout + result.stderr).lower())


if __name__ == "__main__":
    unittest.main()
