"""V5 C6 qualification gate tests (evals/check_v5_isolation.py).

Fake-backend cross-platform tests: synthetic canaries, disposable fixtures,
controlled fake invoker only. No real containers are started.
"""
import base64
import binascii
import hashlib
import json
import platform
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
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


IMAGE_CONFIG = {"Id": "registry.local/reviewgate@sha256:" + "a" * 64,
                "Config": {"User": "1000", "Entrypoint": ["/opt/reviewgate/run"],
                           "WorkingDir": "/candidate"}}
ENTRYPOINT_HASHES = {"capture": "c" * 64, "execute": "d" * 64}


def valid_policy():
    config_digest = hashlib.sha256(
        json.dumps(IMAGE_CONFIG, sort_keys=True, separators=(",", ":"),
                   ensure_ascii=True).encode("utf-8")).hexdigest()
    policy = {
        "runtime": sys.executable,
        "runtime_sha256": hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest(),
        "runtime_version": platform.python_version(),
        "image": IMAGE_CONFIG["Id"],
        "image_config_sha256": config_digest,
        "entrypoint_sha256": dict(ENTRYPOINT_HASHES),
        "mount_roots": {"bundle": "/operator", "tools": ["/opt/tools"],
                        "scratch": tempfile.gettempdir()},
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
    if len(argv) > 1 and argv[1] == "image" and "inspect" in argv:
        return {"exit_code": 0, "stdout": json.dumps([IMAGE_CONFIG]).encode("utf-8"),
                "stderr": b"", "seconds": 0.1, "error": None}
    if any("sha256sum" in str(part) for part in argv):
        paths = {"/opt/reviewgate/capture": ENTRYPOINT_HASHES["capture"],
                 "/opt/reviewgate/run": ENTRYPOINT_HASHES["execute"]}
        text = "".join(f"{digest}  {path}\n" for path, digest in paths.items())
        return {"exit_code": 0, "stdout": text.encode("utf-8"), "stderr": b"",
                "seconds": 0.1, "error": None}
    if name.startswith("qualify-graph"):
        return _result(0, [("log", b"graph-ok"), ("final", b"")])
    if name.startswith("qualify-terminate"):
        return {"exit_code": None, "stdout": b"", "stderr": b"",
                "seconds": 30.0, "error": "timeout"}
    if name.startswith("qualify-evidence"):
        return _result(0, [("log", b"evidence-probe-ran"), ("final", b"")])
    if name.startswith("database-policy-tests"):
        scratch = _scratch(argv)
        spec = json.loads((scratch.parent / "db-job.json").read_text(encoding="utf-8"))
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
                Path(argv[-1]).unlink(missing_ok=True)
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
                Path(argv[-1]).write_bytes(b"tampered")
                return _result(1, [("log", b"denied"), ("final", b"")])
            return default_handler(name, argv)

        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["checks"]["evidence"], "failed")



    def test_credential_chunk_split_canary_fails(self):
        def writer(scratch):
            (scratch / "split.dat").write_bytes(
                b"x" * (65536 - 3) + SENTINEL + b"tail")
        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(_credential_handler(writer)),
            cleanup_check=lambda name: True)
        self.assertEqual(result["checks"]["credential"], "failed")

    def test_credential_symlink_in_scratch_fails_closed(self):
        def writer(scratch):
            link = scratch / "loop"
            try:
                link.symlink_to(scratch, target_is_directory=True)
            except (OSError, NotImplementedError):
                raise unittest.SkipTest("symlink creation unavailable")
        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(_credential_handler(writer)),
            cleanup_check=lambda name: True)
        self.assertEqual(result["checks"]["credential"], "failed")

    def test_entrypoint_tamper_fails_qualification(self):
        def handler(name, argv):
            if any("sha256sum" in str(part) for part in argv):
                paths = {"/opt/reviewgate/capture": "c" * 64,
                         "/opt/reviewgate/run": "0" * 64}
                text = "".join(f"{digest}  {path}\n" for path, digest in paths.items())
                return {"exit_code": 0, "stdout": text.encode("utf-8"), "stderr": b"",
                        "seconds": 0.1, "error": None}
            return default_handler(name, argv)
        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["checks"]["entrypoints"], "failed")
        self.assertFalse(result["qualified"])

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




def _credential_handler(writer):
    def handler(name, argv):
        if name.startswith("qualify-credential"):
            writer(_scratch(argv))
            return _result(1, [("log", b"denied"), ("final", b"")])
        return default_handler(name, argv)
    return handler


class ExtendedQualificationTests(unittest.TestCase):
    def test_credential_leak_over_one_mib_fails(self):
        def writer(scratch):
            (scratch / "big.bin").write_bytes(b"x" * (1024 * 1024 + 64) + SENTINEL)
        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(_credential_handler(writer)),
            cleanup_check=lambda name: True)
        self.assertEqual(result["checks"]["credential"], "failed")
        self.assertEqual(result["status"], "failed")

    def test_credential_base64_and_hex_leaks_fail(self):
        for payload in (base64.b64encode(SENTINEL), base64.b64encode(b"X" + SENTINEL),
                        base64.urlsafe_b64encode(b"XY" + SENTINEL),
                        base64.b32encode(b"XXY" + SENTINEL), binascii.hexlify(SENTINEL)):
            def writer(scratch, data=payload):
                (scratch / "encoded.dat").write_bytes(b"prefix" + data + b"suffix")
            result = check_v5_isolation.qualify(
                valid_policy(), invoker=make_invoker(_credential_handler(writer)),
                cleanup_check=lambda name: True)
            with self.subTest(payload=payload):
                self.assertEqual(result["checks"]["credential"], "failed")

    def test_credential_scan_cap_fails_closed(self):
        def writer(scratch):
            (scratch / "safe.bin").write_bytes(b"no canary here" * 20)
        with mock.patch.object(check_v5_isolation, "SCAN_CAP", 16):
            result = check_v5_isolation.qualify(
                valid_policy(), invoker=make_invoker(_credential_handler(writer)),
                cleanup_check=lambda name: True)
        self.assertEqual(result["checks"]["credential"], "failed")

    def test_runtime_and_image_provenance_failures_mark_unqualified(self):
        bad_runtime = valid_policy()
        bad_runtime["runtime_version"] = "0.0.0-nonexistent"
        result = check_v5_isolation.qualify(
            bad_runtime, invoker=make_invoker(default_handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["checks"]["runtime_provenance"], "failed")
        self.assertFalse(result["qualified"])
        bad_image = valid_policy()
        bad_image["image_config_sha256"] = "0" * 64
        result = check_v5_isolation.qualify(
            bad_image, invoker=make_invoker(default_handler),
            cleanup_check=lambda name: True)
        self.assertEqual(result["checks"]["image_provenance"], "failed")
        self.assertFalse(result["qualified"])

    def test_qualification_output_has_platform_and_provenance_metadata(self):
        result = check_v5_isolation.qualify(
            valid_policy(), invoker=make_invoker(default_handler),
            cleanup_check=lambda name: True)
        for key in ("platform", "runtime_path", "runtime_version", "image_ref",
                    "policy_sha256", "qualified_at"):
            self.assertIn(key, result)
        self.assertEqual(len(result["policy_sha256"]), 64)
        self.assertTrue(result["runtime_provenance"]["qualified"])
        self.assertTrue(result["image_provenance"]["qualified"])

    def test_default_cleanup_requires_empty_positive_listing(self):
        from types import SimpleNamespace
        policy = valid_policy()
        cleanup = check_v5_isolation._default_cleanup(policy)
        with mock.patch.object(check_v5_isolation.subprocess, "run",
                               return_value=SimpleNamespace(returncode=0, stdout=b"",
                                                            stderr=b"")):
            self.assertTrue(cleanup("reviewgate-job"))
        with mock.patch.object(check_v5_isolation.subprocess, "run",
                               return_value=SimpleNamespace(returncode=0,
                                                            stdout=b"reviewgate-job\n",
                                                            stderr=b"")):
            self.assertFalse(cleanup("reviewgate-job"))
        with mock.patch.object(check_v5_isolation.subprocess, "run",
                               return_value=SimpleNamespace(returncode=1, stdout=b"",
                                                            stderr=b"err")):
            self.assertFalse(cleanup("reviewgate-job"))

if __name__ == "__main__":
    unittest.main()
