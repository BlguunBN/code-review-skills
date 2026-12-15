"""V5 C3 — isolated worker routing: fixed argv, frames, no host fallback."""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "code-quality-gate" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import oq_graph  # noqa: E402
import providers  # noqa: E402
import review_workspace  # noqa: E402
import runners  # noqa: E402
import scanners  # noqa: E402
import store  # noqa: E402
import worker  # noqa: E402

IMAGE = "registry.local/reviewgate@sha256:" + "a" * 64


def valid_policy(runtime="/usr/bin/podman"):
    runtime_path = Path(runtime)
    digest = (hashlib.sha256(runtime_path.read_bytes()).hexdigest()
              if runtime_path.is_file() else "b" * 64)
    return {
        "runtime": runtime,
        "runtime_sha256": digest,
        "runtime_version": "synthetic-runtime",
        "image": IMAGE,
        "image_config_sha256": "c" * 64,
        "entrypoint_sha256": {"execute": "d" * 64, "capture": "e" * 64},
        "mount_roots": {"bundle": "/operator/bundle", "tools": ["/opt/tools"],
                        "scratch": "/run/reviewgate"},
        "network": "none",
        "uid": 1000,
        "limits": {"memory": "1g", "cpus": "2", "pids": 128},
        "entrypoints": {"execute": "/opt/reviewgate/run", "capture": "/opt/reviewgate/capture"},
    }


def valid_job(**overrides):
    job = {
        "id": "job-1",
        "kind": "execute",
        "bundle": "/operator/bundle",
        "tools": ["/opt/tools/gitleaks"],
        "scratch": "/run/reviewgate/job-1",
        "command": ["/opt/tools/gitleaks", "detect", "--source=/candidate"],
        "timeout": 120,
    }
    job.update(overrides)
    return job


def frame(kind, seq, payload=b""):
    return json.dumps({"kind": kind, "seq": seq,
                       "payload": base64.b64encode(payload).decode("ascii")}).encode("utf-8")


def framed(stdout_payload=b"ok", artifacts=()):
    lines = []
    seq = 0
    for kind, payload in artifacts:
        lines.append(frame(kind, seq, payload))
        seq += 1
    lines.append(frame("log", seq, stdout_payload))
    seq += 1
    lines.append(frame("final", seq, b"{}"))
    return b"\n".join(lines) + b"\n"


class BuildArgvTests(unittest.TestCase):
    def test_decisive_missing_runtime_raises(self):
        with self.assertRaises(ValueError):
            worker.build_argv({"action": "test"}, {"runtime": None})

    def test_valid_argv_has_fixed_isolation_options(self):
        argv = worker.build_argv(valid_job(), valid_policy())
        for option in ("--pull=never", "--network=none", "--read-only", "--cap-drop=all",
                       "--security-opt=no-new-privileges", "--pids-limit=128",
                       "--memory=1g", "--cpus=2", "--user=1000"):
            self.assertIn(option, argv)
        self.assertIn("/operator/bundle:/candidate:ro", argv)
        self.assertIn("/opt/tools/gitleaks:/opt/tools/gitleaks:ro", argv)
        self.assertIn(IMAGE, argv)
        self.assertIn("/opt/reviewgate/run", argv)
        self.assertEqual(argv[0], "/usr/bin/podman")

    def test_tag_only_image_rejected(self):
        policy = valid_policy()
        policy["image"] = "registry.local/reviewgate:latest"
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(), policy)

    def test_missing_resource_limits_rejected(self):
        for limits in (None, {}, {"memory": "1g"}, {"memory": "1g", "cpus": "2", "pids": 0}):
            policy = valid_policy()
            if limits is None:
                policy.pop("limits", None)
            else:
                policy["limits"] = limits
            with self.subTest(limits=limits):
                with self.assertRaises(ValueError):
                    worker.build_argv(valid_job(), policy)

    def test_network_request_rejected(self):
        policy = valid_policy()
        policy["network"] = "host"
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(), policy)

    def test_root_user_rejected(self):
        policy = valid_policy()
        policy["uid"] = 0
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(), policy)

    def test_unknown_kind_and_bad_id_rejected(self):
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(kind="shell"), valid_policy())
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(id="../escape"), valid_policy())

    def test_writable_host_mount_rejected(self):
        job = valid_job(mounts=[{"source": "/home/user", "destination": "/job/home",
                                  "read_only": False}])
        with self.assertRaises(ValueError):
            worker.build_argv(job, valid_policy())

    def test_relative_tool_mount_rejected(self):
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(tools=["relative/tool"]), valid_policy())

    def test_timeout_over_cap_rejected(self):
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(timeout=3600), valid_policy())

    def test_non_bool_read_only_rejected(self):
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(mounts=[{"source": "/home/user",
                                                  "destination": "/job/home",
                                                  "read_only": 0}]), valid_policy())

    def test_mount_grammar_injection_rejected(self):
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(bundle="/operator/bundle:/tmp/evil"), valid_policy())
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(bundle="/"), valid_policy())



    def test_version_pin_requires_exact_token_not_substring(self):
        policy = valid_policy(sys.executable)
        policy["runtime_version"] = "3.1"
        with self.assertRaises(ValueError):
            worker.verify_runtime(policy)

    def test_verify_entrypoints_hashes_match_and_tamper_fails(self):
        policy = valid_policy()
        paths = {"capture": "/opt/reviewgate/capture", "execute": "/opt/reviewgate/run"}
        lines = "".join(f"{policy['entrypoint_sha256'][kind]}  {path}\n"
                        for kind, path in paths.items()).encode("utf-8")

        def invoker(argv, stdin_bytes, timeout):
            return {"exit_code": 0, "stdout": lines, "stderr": b"", "seconds": 0.1,
                    "error": None}

        self.assertEqual(worker.verify_entrypoints(policy, invoker=invoker)["entrypoints"],
                         policy["entrypoint_sha256"])
        tampered = lines.replace(policy["entrypoint_sha256"]["execute"].encode(),
                                 ("0" * 64).encode())
        def bad(argv, stdin_bytes, timeout):
            return {"exit_code": 0, "stdout": tampered, "stderr": b"", "seconds": 0.1,
                    "error": None}
        with self.assertRaises(ValueError):
            worker.verify_entrypoints(policy, invoker=bad)

    def test_sensitive_mount_paths_and_scratch_reuse_rejected(self):
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(bundle="/operator/bundle/.git"), valid_policy())
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(tools=["/opt/tools/docker.sock"]), valid_policy())
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(scratch="/run/reviewgate"), valid_policy())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "scratch-root"
            scratch = root / "job-1"
            scratch.mkdir(parents=True)
            (scratch / "stale.txt").write_text("old", encoding="utf-8")
            policy = valid_policy()
            policy["mount_roots"]["scratch"] = str(root)
            with self.assertRaises(ValueError):
                worker.build_argv(valid_job(scratch=str(scratch)), policy)

class ExecuteTests(unittest.TestCase):
    def test_missing_runtime_binary_never_runs_on_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            sentinel = Path(tmp) / "ran.txt"
            policy = valid_policy(runtime=str(Path(tmp) / "no-podman"))
            job = valid_job(command=[sys.executable, "-c",
                                     f"open({str(sentinel)!r}, 'w').write('x')"])
            result = worker.execute(job, policy)
            self.assertIsNone(result["exit_code"])
            self.assertIn("unavailable", result["error"])
            self.assertFalse(sentinel.exists())

    def test_framed_output_decoded(self):
        def invoker(argv, stdin_bytes, timeout):
            self.assertIn("--network=none", argv)
            return {"exit_code": 0, "stdout": framed(b"hello", [("artifact", b"DATA")]),
                    "stderr": b"", "seconds": 0.5, "error": None}
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Path(tmp) / "fake-runtime"
            runtime.write_bytes(b"fake")
            result = worker.execute(valid_job(), valid_policy(str(runtime)), invoker=invoker,
                                    cleanup_check=lambda name: True)
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["stdout"], b"hello")
        self.assertEqual(result["artifacts"][0]["data"], b"DATA")
        self.assertIsNone(result["error"])

    def _execute_with_stdout(self, stdout):
        def invoker(argv, stdin_bytes, timeout):
            return {"exit_code": 0, "stdout": stdout, "stderr": b"", "seconds": 0.1, "error": None}
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Path(tmp) / "fake-runtime"
            runtime.write_bytes(b"fake")
            return worker.execute(valid_job(), valid_policy(str(runtime)), invoker=invoker,
                                  cleanup_check=lambda name: True)

    def test_repeated_seq_rejected(self):
        stdout = frame("log", 0, b"a") + b"\n" + frame("log", 0, b"b") + b"\n"
        result = self._execute_with_stdout(stdout)
        self.assertIsNotNone(result["error"])
        self.assertEqual(result["artifacts"], [])

    def test_unknown_frame_kind_rejected(self):
        stdout = frame("shell", 0, b"x") + b"\n" + frame("final", 1) + b"\n"
        result = self._execute_with_stdout(stdout)
        self.assertIsNotNone(result["error"])

    def test_frame_after_final_rejected(self):
        stdout = frame("log", 0, b"a") + b"\n" + frame("final", 1) + b"\n" + frame("log", 2, b"b") + b"\n"
        result = self._execute_with_stdout(stdout)
        self.assertIsNotNone(result["error"])

    def test_oversized_stream_rejected(self):
        result = self._execute_with_stdout(b"x" * (worker.STREAM_CAP + 1))
        self.assertIsNotNone(result["error"])
        self.assertEqual(result["artifacts"], [])

    def test_malformed_frame_rejected(self):
        result = self._execute_with_stdout(b"not-json\n")
        self.assertIsNotNone(result["error"])

    def test_missing_final_frame_rejected(self):
        stdout = frame("log", 0, b"a") + b"\n" + frame("artifact", 1, b"x") + b"\n"
        result = self._execute_with_stdout(stdout)
        self.assertIsNotNone(result["error"])
        self.assertEqual(result["artifacts"], [])

    def test_artifact_kind_preserved(self):
        payload = base64.b64encode(b"PROOF").decode()
        stdout = (json.dumps({"kind": "artifact", "seq": 0,
                              "artifact_kind": "database-proof",
                              "payload": payload}) + "\n").encode() + frame("final", 1) + b"\n"
        result = self._execute_with_stdout(stdout)
        self.assertIsNone(result["error"])
        self.assertEqual(result["artifacts"][0]["kind"], "database-proof")

    def test_artifact_kind_invalid_rejected(self):
        payload = base64.b64encode(b"x").decode()
        stdout = (json.dumps({"kind": "artifact", "seq": 0,
                              "artifact_kind": "../evil",
                              "payload": payload}) + "\n").encode() + frame("final", 1) + b"\n"
        result = self._execute_with_stdout(stdout)
        self.assertIsNotNone(result["error"])
        self.assertEqual(result["artifacts"], [])

    def test_artifact_kind_defaults_to_artifact(self):
        stdout = frame("artifact", 0, b"x") + b"\n" + frame("final", 1) + b"\n"
        result = self._execute_with_stdout(stdout)
        self.assertIsNone(result["error"])
        self.assertEqual(result["artifacts"][0]["kind"], "artifact")

    def test_artifact_kind_reserved_rejected(self):
        payload = base64.b64encode(b"x").decode()
        stdout = (json.dumps({"kind": "artifact", "seq": 0,
                              "artifact_kind": "log",
                              "payload": payload}) + "\n").encode() + frame("final", 1) + b"\n"
        result = self._execute_with_stdout(stdout)
        self.assertIsNotNone(result["error"])
        self.assertEqual(result["artifacts"], [])

    def test_timeout_reported_and_cleanup_attempted(self):
        cleaned = []
        def invoker(argv, stdin_bytes, timeout):
            return {"exit_code": None, "stdout": b"", "stderr": b"", "seconds": 5.0,
                    "error": "timeout"}
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Path(tmp) / "fake-runtime"
            runtime.write_bytes(b"fake")
            with mock.patch.object(worker, "_cleanup", lambda rt, name: cleaned.append(name)):
                result = worker.execute(valid_job(), valid_policy(str(runtime)), invoker=invoker)
        self.assertIn("timeout", result["error"])
        self.assertEqual(len(cleaned), 1)
        self.assertTrue(cleaned[0].startswith("reviewgate-job-1-"), cleaned)


class RoutingTests(unittest.TestCase):
    def test_bounded_invoke_unavailable_worker_never_spawns_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "no-podman")
            with mock.patch.object(oq_graph.subprocess, "Popen") as popen:
                result = oq_graph.bounded_invoke(
                    ["/opt/tools/gitleaks"], tmp, 10,
                    worker=dict(valid_policy(missing), bundle="/operator/bundle"))
            popen.assert_not_called()
        self.assertIsNone(result["exit_code"])
        self.assertIn("unavailable", result["error"])

    def test_scanner_worker_unavailable_falls_back_never_to_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            raw_dir = run_dir / "raw"
            raw_dir.mkdir(parents=True)
            ctx = {
                "repo": str(Path(tmp) / "repo"),
                "source": str(Path(tmp) / "repo"),
                "versions": {"gitleaks": "1"},
                "run_dir": run_dir,
                "raw_dir": raw_dir,
                "config": {},
                "plan": {"plan_id": "p", "snapshot_id": "s", "snapshot": {}, "mode": "FAST"},
                "timeout": 10,
                "worker": dict(valid_policy(str(Path(tmp) / "no-podman")),
                               bundle="/operator/bundle"),
            }
            with mock.patch.object(scanners, "run_process") as host_run:
                step = scanners.execute_scanner(
                    "secret-scan", "gitleaks", ["gitleaks", "detect"], lambda text: [], ctx)
            host_run.assert_not_called()
        self.assertEqual(step["outcome"], "error")
        self.assertIn("worker", step["status_note"])

    def test_empty_worker_dict_never_falls_back_to_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = oq_graph.bounded_invoke(
                [sys.executable, "-c", "pass"], tmp, 10, worker={})
            self.assertIsNone(result["exit_code"])
            self.assertIn("unavailable", result["error"])

    def test_worker_without_scratch_never_spawns_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(oq_graph.subprocess, "Popen") as popen:
                result = oq_graph.bounded_invoke(
                    ["/opt/tools/gitleaks"], tmp, 10,
                    worker=dict(valid_policy(), bundle="/operator/bundle"))
            popen.assert_not_called()
        self.assertIn("scratch", result["error"])

    def test_scanner_end_to_end_via_fake_worker(self):
        def fake_execute(job, policy):
            argv = worker.build_argv(job, policy)
            mounts = [argv[i + 1] for i, part in enumerate(argv) if part == "-v"]
            scratch = next(m.rsplit(":", 1)[0] for m in mounts if m.endswith(":/job"))
            out = Path(scratch) / "raw"
            out.mkdir(parents=True, exist_ok=True)
            (out / "secret-scan.json").write_text("[]", encoding="utf-8")
            return {"exit_code": 0, "stdout": framed(b"ok"), "stderr": b"",
                    "seconds": 0.1, "error": None, "artifacts": [], "job_id": job["id"]}

        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run"
            raw_dir = run_dir / "raw"
            raw_dir.mkdir(parents=True)
            ctx = {
                "repo": str(Path(tmp) / "repo"),
                "source": str(Path(tmp) / "repo"),
                "versions": {"gitleaks": "1"},
                "run_dir": run_dir,
                "raw_dir": raw_dir,
                "config": {},
                "plan": {"plan_id": "p", "snapshot_id": "s", "snapshot": {}, "mode": "FAST"},
                "timeout": 10,
                "worker": dict(valid_policy(), bundle="/operator/bundle",
                               mount_roots={"bundle": "/operator/bundle",
                                            "tools": ["/opt/tools"],
                                            "scratch": str(run_dir)}),
            }
            with mock.patch.object(scanners, "run_process") as host_run, \
                    mock.patch.object(scanners.worker, "execute", fake_execute):
                step = scanners.execute_scanner(
                    "secret-scan", "gitleaks",
                    ["gitleaks", "detect", "--report-path", str(raw_dir / "secret-scan.json")],
                    lambda data, source: [], ctx)
            host_run.assert_not_called()
        self.assertEqual(step["outcome"], "passed")
        self.assertEqual(step["findings"], [])


class Batch2RegressionTests(unittest.TestCase):
    def test_git_argv_neutralizes_candidate_config(self):
        argv = review_workspace._git_argv(Path("."), ["status", "--porcelain"])
        joined = " ".join(argv)
        self.assertIn("core.fsmonitor=", joined)
        self.assertIn("core.hooksPath=", joined)
        self.assertIn("core.pager=cat", joined)

    def test_verify_bundle_gitfile_escape_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "bundle"
            bundle.mkdir()
            (bundle / ".git").write_text("gitdir: /outside/the/bundle\n", encoding="utf-8")
            (bundle / "code.py").write_text("print(1)\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                review_workspace.verify_bundle(bundle, store.tree_sha256(bundle))

    def test_long_job_id_returns_unavailable_not_raise(self):
        result = worker.execute(valid_job(id="j" * 64), valid_policy())
        self.assertIsNone(result["exit_code"])
        self.assertIn("unavailable", result["error"])

    def test_provider_error_does_not_copyback_worker_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run_dir = root / "run"
            run_dir.mkdir()
            raw_dir = run_dir / "raw"
            raw_dir.mkdir()
            ctx = {
                "repo": root, "source": root, "raw_dir": raw_dir, "run_dir": run_dir,
                "config": {}, "versions": {}, "ai_timeout": 60,
                "plan": {"snapshot": {"base": "0" * 40, "head": "1" * 40}},
                "execution_policy": {"level": "test"},
                "scratch_dir": str(root / "scratch"),
                "worker": dict(valid_policy(), bundle="/operator/bundle"),
            }

            def fake_execute(job, policy):
                planted = Path(job["scratch"]) / "raw"
                planted.mkdir(parents=True, exist_ok=True)
                (planted / "openqodex.json").write_text("{}", encoding="utf-8")
                return {"exit_code": None, "stdout": b"", "stderr": b"boom",
                        "seconds": 0.1, "error": "worker timeout", "artifacts": []}

            with mock.patch.object(providers.worker, "execute", fake_execute):
                step = providers._run_ai_review_inner("openqodex", ctx)
            self.assertIn("worker execution unavailable", step["status_note"])
            self.assertFalse((raw_dir / "openqodex.json").exists())

    @unittest.skipUnless(os.name == "nt", "junctions are Windows-only")
    def test_copyback_tree_rejects_junction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            target.mkdir()
            (target / "secret.txt").write_text("secret", encoding="utf-8")
            scratch_raw = root / "scratch-raw"
            scratch_raw.mkdir()
            link = scratch_raw / "link"
            proc = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)],
                                  capture_output=True)
            if proc.returncode != 0:
                self.skipTest("junction creation unavailable")
            with self.assertRaises(ValueError):
                scanners._copyback_tree(scratch_raw, root / "dest")

    def test_oq_worker_rewrites_cwd_tokens(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cwd = root / "ws"
            cwd.mkdir()
            captured = {}

            def fake_execute(job, policy):
                captured["command"] = job["command"]
                return {"exit_code": 0, "stdout": b"{}", "stderr": b"",
                        "seconds": 0.1, "error": None, "artifacts": []}

            with mock.patch.object(worker, "execute", fake_execute):
                result = oq_graph.bounded_invoke(
                    ["openqodex", "build", "--cwd", str(cwd)], cwd, 10,
                    scratch=str(root / "scratch"),
                    worker=dict(valid_policy(), bundle="/operator/bundle"))
            self.assertEqual(result["exit_code"], 0)
            self.assertIn("/candidate", captured["command"])
            self.assertNotIn(str(cwd), captured["command"])

    def test_pinned_preflight_does_not_probe_host(self):
        found = runners.pinned_preflight({}, {"versions": {"gitleaks": "8.28.0"}})
        self.assertTrue(found["tools"]["gitleaks"]["available"])
        self.assertIsNone(found["tools"]["gitleaks"]["path"])
        self.assertFalse(found["tools"]["semgrep"]["available"])


class RestrictedCliTests(unittest.TestCase):
    def _repo(self, root):
        repo = root / "repo"
        repo.mkdir()
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        subprocess.run(["git", "init", "-q"], cwd=repo, env=env, check=True)
        (repo / "code.py").write_text("print(1)\n", encoding="utf-8")
        subprocess.run(["git", "add", "-A"], cwd=repo, env=env, check=True)
        subprocess.run(["git", "commit", "-qm", "one"], cwd=repo, env=env, check=True)
        return repo

    def test_restricted_without_worker_refused_before_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = self._repo(root)
            bundle = root / "bundle"
            bundle.mkdir()
            (bundle / "code.py").write_text("print(1)\n", encoding="utf-8")
            config_path = root / "operator.json"
            config_path.write_text(json.dumps({
                "v5": {"enabled": True, "execution": "restricted", "graph": "disabled",
                       "bundle": str(bundle), "bundle_sha256": "b" * 64},
            }), encoding="utf-8")
            run_dir = root / "run"
            proc = subprocess.run(
                [sys.executable, str(SCRIPTS / "review.py"), "run", "--repo", str(repo),
                 "--config", str(config_path), "--run-dir", str(run_dir)],
                capture_output=True, text=True, timeout=180)
            output = proc.stdout + proc.stderr
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("worker", output.lower())
            self.assertFalse((run_dir / "plan.json").exists())




class ProvenanceAndMountTests(unittest.TestCase):
    def test_missing_policy_provenance_or_mount_roots_rejected(self):
        for key in ("runtime_sha256", "runtime_version", "image_config_sha256",
                    "entrypoint_sha256", "mount_roots"):
            policy = valid_policy()
            policy.pop(key)
            with self.subTest(key=key), self.assertRaises(ValueError):
                worker.validate_policy(policy)

    def test_extra_mounts_require_exact_policy_approval(self):
        policy = valid_policy()
        policy["mount_roots"]["mounts"] = [
            {"source": "/opt/rules", "destination": "/rules", "read_only": True}]
        job = valid_job(mounts=[{"source": "/opt/rules", "destination": "/rules",
                                 "read_only": True}])
        argv = worker.build_argv(job, policy)
        self.assertIn("/opt/rules:/rules:ro", argv)
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(mounts=[{"source": "/opt/rules",
                                                 "destination": "/other",
                                                 "read_only": True}]), policy)
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(mounts=[{"source": "/opt/rules",
                                                 "destination": "/rules",
                                                 "read_only": False}]), policy)

    def test_bundle_tool_and_scratch_outside_roots_rejected(self):
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(bundle="/operator/other"), valid_policy())
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(tools=["/tmp/tool"]), valid_policy())
        with self.assertRaises(ValueError):
            worker.build_argv(valid_job(scratch="/tmp/outside-job"), valid_policy())

    def test_symlink_escape_from_approved_root_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "approved"
            root.mkdir()
            outside = Path(tmp) / "outside"
            outside.mkdir()
            link = root / "escape"
            try:
                link.symlink_to(outside, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation unavailable")
            policy = valid_policy()
            policy["mount_roots"]["bundle"] = str(root)
            with self.assertRaises(ValueError):
                worker.build_argv(valid_job(bundle=str(link / "bundle")), policy)

    def test_verify_runtime_hash_and_version_pins(self):
        policy = valid_policy(sys.executable)
        policy["runtime_version"] = ".".join(map(str, sys.version_info[:3]))
        result = worker.verify_runtime(policy)
        self.assertEqual(result["sha256"], policy["runtime_sha256"])
        bad_hash = dict(policy, runtime_sha256="0" * 64)
        with self.assertRaises(ValueError):
            worker.verify_runtime(bad_hash)
        bad_version = dict(policy, runtime_version="0.0.0-does-not-exist")
        with self.assertRaises(ValueError):
            worker.verify_runtime(bad_version)

    def test_verify_image_config_digest(self):
        config = {"Id": IMAGE, "Config": {"User": "1000"}}
        policy = valid_policy()
        policy["image_config_sha256"] = worker.image_config_digest(config)
        probe = lambda argv: {"exit_code": 0, "stdout": json.dumps([config]).encode("utf-8"),
                              "stderr": b"", "seconds": 0.1, "error": None}
        result = worker.verify_image(policy, probe=probe)
        self.assertEqual(result["config_sha256"], policy["image_config_sha256"])
        with self.assertRaises(ValueError):
            worker.verify_image(dict(policy, image_config_sha256="0" * 64), probe=probe)

    def test_database_job_spec_is_only_allowed_scratch_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "scratch-root"
            scratch = root / "database-policy-tests"
            scratch.mkdir(parents=True)
            (scratch / "db-job.json").write_text("{}", encoding="utf-8")
            policy = valid_policy()
            policy["mount_roots"]["scratch"] = str(root)
            job = valid_job(scratch=str(scratch), expected={"instance_id": "x"})
            argv = worker.build_argv(job, policy)
            self.assertIn(f"{scratch}:/job", argv)
            (scratch / "stale.txt").write_text("old", encoding="utf-8")
            with self.assertRaises(ValueError):
                worker.build_argv(job, policy)

    def test_entrypoint_paths_reject_shell_characters(self):
        policy = valid_policy()
        policy["entrypoints"]["execute"] = "/opt/reviewgate/run;id"
        with self.assertRaises(ValueError):
            worker.validate_policy(policy)

    def test_execute_records_provenance_and_cleanup_failure_fails_closed(self):
        def invoker(argv, stdin_bytes, timeout):
            return {"exit_code": 0, "stdout": framed(b"ok"), "stderr": b"",
                    "seconds": 0.1, "error": None}
        with tempfile.TemporaryDirectory() as tmp:
            runtime = Path(tmp) / "fake-runtime"
            runtime.write_bytes(b"fake")
            policy = valid_policy(str(runtime))
            ok = worker.execute(valid_job(), policy, invoker=invoker,
                                cleanup_check=lambda name: True)
            self.assertEqual(ok["provenance"]["image"], IMAGE)
            self.assertEqual(len(ok["provenance"]["mount_manifest_sha256"]), 64)
            self.assertTrue(ok["cleanup_verified"])
            bad = worker.execute(valid_job(), policy, invoker=invoker,
                                 cleanup_check=lambda name: False)
            self.assertFalse(bad["cleanup_verified"])
            self.assertIn("cleanup", bad["error"])

    def test_cleanup_requires_positive_absence_query(self):
        from types import SimpleNamespace
        policy = valid_policy()
        with mock.patch.object(worker.subprocess, "run",
                               return_value=SimpleNamespace(returncode=1,
                                                            stdout=b"", stderr=b"err")):
            self.assertFalse(worker._cleanup(policy["runtime"], "reviewgate-job"))
        with mock.patch.object(worker.subprocess, "run",
                               return_value=SimpleNamespace(returncode=0, stdout=b"",
                                                            stderr=b"")):
            self.assertTrue(worker._cleanup(policy["runtime"], "reviewgate-job"))
        with mock.patch.object(worker.subprocess, "run",
                               return_value=SimpleNamespace(returncode=0,
                                                            stdout=b"reviewgate-job\n",
                                                            stderr=b"")):
            self.assertFalse(worker._cleanup(policy["runtime"], "reviewgate-job"))


if __name__ == "__main__":
    unittest.main()
