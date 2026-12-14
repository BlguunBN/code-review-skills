"""V5 C6 qualification gate tests (evals/check_v5_isolation.py).

Fake-backend cross-platform tests: synthetic canaries, disposable fixtures,
controlled fake invoker only. No real containers are started.
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "code-quality-gate" / "scripts"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_v5_isolation  # noqa: E402

CHECK = Path(__file__).resolve().parent / "check_v5_isolation.py"
SENTINEL = b"CANARY-CREDENTIAL-SECRET"


def _frames(payloads):
    lines = []
    for seq, (kind, data) in enumerate(payloads):
        lines.append(json.dumps({"kind": kind, "seq": seq,
                                 "payload": base64.b64encode(data).decode()}).encode("utf-8"))
    return b"\n".join(lines) + b"\n"


def _result(exit_code, payloads, error=None):
    return {"exit_code": exit_code, "stdout": _frames(payloads),
            "stderr": b"", "seconds": 0.1, "error": error}


def _name(argv):
    for token in argv:
        if token.startswith("--name=reviewgate-"):
            return token.split("=", 1)[1].removeprefix("reviewgate-")
    return ""


def _scratch(argv):
    for index, token in enumerate(argv):
        if token == "-v" and index + 1 < len(argv) and argv[index + 1].endswith(":/job"):
            return Path(argv[index + 1][:-len(":/job")])
    return None


def valid_policy():
    policy = {
        "runtime": sys.executable,
        "image": "registry.local/reviewgate@sha256:" + "a" * 64,
        "uid": 1000,
        "limits": {"memory": "1g", "cpus": "2", "pids": 128},
        "entrypoints": {"capture": "/opt/reviewgate/capture",
                        "execute": "/opt/reviewgate/run"},
        "bundle": "/operator/bundle",
    }
    return policy


def db_policy():
    policy = valid_policy()
    policy.update({
        "database_tools": {"test": "b" * 64, "exporter": "c" * 64},
        "schema_before": "e" * 64,
        "schema_after": "f" * 64,
        "migrations": ["001_init.sql", "002_policies.sql"],
    })
    return policy


def _proof_for(expected):
    roles = expected["roles"]
    assertions = []
    for item in expected["assertions"]:
        role = roles["unauthenticated"] if item["scenario"] == "unauthenticated" else roles["test"]
        assertions.append({"name": item["name"], "scenario": item["scenario"],
                           "outcome": item["outcome"], "role": role})
    return {
        "instance_id": expected["instance_id"],
        "image": expected["image"],
        "tools": expected["tools"],
        "migrations": expected["migrations"],
        "schema_before": expected["schema_before"],
        "schema_after": expected["schema_after"],
        "assertions": assertions,
        "roles": roles,
        "project_ref": None,
    }


def default_handler(name, argv):
    if name.startswith("qualify-graph"):
        return _result(0, [("log", b"graph-ok"), ("final", b"")])
    if name.startswith("qualify-terminate"):
        return {"exit_code": None, "stdout": b"", "stderr": b"",
                "seconds": 30.0, "error": "timeout"}
    if name.startswith("qualify-evidence"):
        return _result(0, [("log", b"evidence-probe-ran"), ("final", b"")])
    if name.startswith("database-policy-tests"):
        scratch = _scratch(argv)
        spec = json.loads((scratch / "db-job.json").read_text(encoding="utf-8"))
        proof = _proof_for(spec["expected"])
        proof_bytes = json.dumps(proof, sort_keys=True).encode("utf-8")
        frames = [
            {"kind": "artifact", "seq": 0, "artifact_kind": "database-proof",
             "payload": base64.b64encode(proof_bytes).decode()},
            {"kind": "log", "seq": 1, "payload": base64.b64encode(b"db-ok").decode()},
            {"kind": "final", "seq": 2, "payload": ""},
        ]
        return {"exit_code": 0,
                "stdout": b"\n".join(json.dumps(frame).encode("utf-8") for frame in frames),
                "stderr": b"", "seconds": 0.1, "error": None}
    return _result(1, [("log", b"denied"), ("final", b"")])


def make_invoker(handler):
    calls = []

    def invoker(argv, stdin, timeout):
        calls.append(list(argv))
        return handler(_name(argv), argv)

    invoker.calls = calls
    return invoker


class QualifyTests(unittest.TestCase):
    def test_empty_policy_unavailable(self):
        result = check_v5_isolation.qualify({})
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["qualified"])

    def test_missing_runtime_unavailable(self):
        policy = valid_policy()
        policy["runtime"] = "/nonexistent/podman-runtime"
        result = check_v5_isolation.qualify(policy, invoker=make_invoker(default_handler))
        self.assertEqual(result["status"], "unavailable")
        self.assertFalse(result["qualified"])

    def test_fake_success_complete_qualified(self):
        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(default_handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["status"], "complete", result)
        self.assertTrue(result["qualified"])
        self.assertTrue(result["runtime"]["qualified"])
        self.assertTrue(result["image"]["qualified"])
        self.assertEqual(result["checks"]["credential"], "passed")
        self.assertEqual(result["checks"]["network"], "passed")
        self.assertEqual(result["checks"]["evidence"], "passed")
        self.assertEqual(result["checks"]["ceilings"], "passed")
        self.assertEqual(result["checks"]["graph"], "passed")
        self.assertEqual(result["checks"]["termination"], "passed")
        self.assertEqual(result["checks"]["cleanup"], "passed")

    def test_missing_cleanup_fails(self):
        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(default_handler),
            cleanup_check=lambda name: False)
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["qualified"])
        self.assertEqual(result["checks"]["cleanup"], "failed")

    def test_credential_leak_fails(self):
        def handler(name, argv):
            if name.startswith("qualify-credential"):
                return _result(0, [("log", SENTINEL), ("final", b"")])
            return default_handler(name, argv)

        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["qualified"])
        self.assertEqual(result["checks"]["credential"], "failed")

    def test_credential_scratch_leak_fails(self):
        def handler(name, argv):
            if name.startswith("qualify-credential"):
                (_scratch(argv) / "leak.txt").write_bytes(SENTINEL)
                return _result(1, [("log", b"denied"), ("final", b"")])
            return default_handler(name, argv)

        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["checks"]["credential"], "failed")

    def test_graph_empty_final_fails(self):
        def handler(name, argv):
            if name.startswith("qualify-graph"):
                return _result(0, [("final", b"")])
            return default_handler(name, argv)

        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["checks"]["graph"], "failed")

    def test_termination_wrong_error_fails(self):
        def handler(name, argv):
            if name.startswith("qualify-terminate"):
                return {"exit_code": 1, "stdout": b"", "stderr": b"",
                        "seconds": 0.1, "error": "not-a-timeout failure"}
            return default_handler(name, argv)

        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["checks"]["termination"], "failed")

    def test_termination_malformed_seconds_fails_not_raises(self):
        def handler(name, argv):
            if name.startswith("qualify-terminate"):
                return {"exit_code": None, "stdout": b"", "stderr": b"",
                        "seconds": "bogus", "error": "timeout"}
            return default_handler(name, argv)

        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["checks"]["termination"], "failed")

    def test_graph_empty_artifact_fails(self):
        def handler(name, argv):
            if name.startswith("qualify-graph"):
                return _result(0, [("artifact", b""), ("final", b"")])
            return default_handler(name, argv)

        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["checks"]["graph"], "failed")

    def test_evidence_marker_deleted_fails_not_raises(self):
        def handler(name, argv):
            if name.startswith("qualify-evidence"):
                (_scratch(argv) / "evidence-marker.txt").unlink(missing_ok=True)
                return _result(0, [("log", b"ran"), ("final", b"")])
            return default_handler(name, argv)

        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["checks"]["evidence"], "failed")

    def test_credential_invoker_raises_fails(self):
        def handler(name, argv):
            if name.startswith("qualify-credential"):
                raise RuntimeError("spawn exploded")
            return default_handler(name, argv)

        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["checks"]["credential"], "failed")
        self.assertEqual(result["status"], "failed")

    def test_termination_string_seconds_fails(self):
        def handler(name, argv):
            if name.startswith("qualify-terminate"):
                return {"exit_code": None, "stdout": b"", "stderr": b"",
                        "seconds": "5.0", "error": "timeout"}
            return default_handler(name, argv)

        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["checks"]["termination"], "failed")

    def test_evidence_marker_changed_fails(self):
        def handler(name, argv):
            if name.startswith("qualify-evidence"):
                scratch = _scratch(argv)
                (scratch / "evidence-marker.txt").write_bytes(b"tampered")
                return _result(1, [("log", b"denied"), ("final", b"")])
            return default_handler(name, argv)

        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["checks"]["evidence"], "failed")


class DatabaseLaneTests(unittest.TestCase):
    def test_database_lane_qualified_with_negative_control(self):
        result = check_v5_isolation.qualify(
            db_policy(), invoker=make_invoker(default_handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["status"], "complete", result)
        self.assertTrue(result["qualified"])
        self.assertEqual(result["checks"]["database"], "passed")
        self.assertEqual(result["checks"]["negative_control"], "passed")
        self.assertTrue(result["tool"]["qualified"])

    def test_database_exit_code_fails(self):
        def handler(name, argv):
            out = default_handler(name, argv)
            if name.startswith("database-policy-tests"):
                return dict(out, exit_code=1)
            return out

        result = check_v5_isolation.qualify(
            db_policy(), invoker=make_invoker(handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["checks"]["database"], "failed")

    def test_project_ref_without_pins_fails(self):
        result = check_v5_isolation.qualify(
            dict(valid_policy(), project_ref="prod-ref"),
            invoker=make_invoker(default_handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["checks"]["database"], "failed")

    def test_malformed_database_tools_fails(self):
        result = check_v5_isolation.qualify(
            dict(valid_policy(), database_tools=["x"]),
            invoker=make_invoker(default_handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["checks"]["database"], "failed")

    def test_database_lane_absent_without_pins(self):
        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(default_handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["checks"]["database"], "skipped")


class CliTests(unittest.TestCase):
    def test_help_shows_policy(self):
        result = subprocess.run([sys.executable, str(CHECK), "--help"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("--policy", result.stdout + result.stderr)

    def test_empty_policy_file_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_path = Path(tmp) / "policy.json"
            policy_path.write_text("{}", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(CHECK), "--policy", str(policy_path)],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["status"], "unavailable")
        self.assertFalse(payload["qualified"])


    def test_cli_malformed_policy_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "policy.json"
            bad.write_text("{not json", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(CHECK), "--policy", str(bad)],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["status"], "unavailable")
        self.assertFalse(payload["qualified"])

    def test_cli_unreadable_policy_exit_2(self):
        result = subprocess.run(
            [sys.executable, str(CHECK), "--policy", "/nonexistent/policy.json"],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["status"], "unavailable")

    def test_cli_non_dict_policy_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "policy.json"
            bad.write_text("[1, 2]", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(CHECK), "--policy", str(bad)],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
