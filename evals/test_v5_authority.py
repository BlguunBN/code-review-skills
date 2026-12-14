import hashlib
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills/code-quality-gate/scripts"
REVIEW = SCRIPTS / "review.py"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import execution_policy
import providers
import review_workspace
import runners
import scanners
from execution_policy import authorize, authorize_export, child_env, policy_for
from test_cli_v4 import FAKE_GITLEAKS, FAKE_OSV
from test_v5_packet import packet_fixture

UNAVAILABLE_GRAPH = {"status": "unavailable", "version": "0.29.0", "generation": None,
                     "edges": [], "omissions": [{"reason": "no stable generation"}]}


class AuthorizeTests(unittest.TestCase):
    def test_plan_decisive_cases(self):
        self.assertFalse(authorize({}, "test"))
        self.assertFalse(authorize({"level": "test"}, "publish"))
        env = child_env({"FAKE_KEY": "x", "HOME": "old", "GATE_ATTESTATION_KEY": "x"},
                        Path("scratch"))
        self.assertNotIn("GATE_ATTESTATION_KEY", env)
        self.assertNotIn("FAKE_KEY", env)
        self.assertNotEqual(env.get("HOME"), "old")

    def test_ordered_levels_include_lower_ones(self):
        self.assertTrue(authorize({"level": "read"}, "read"))
        self.assertFalse(authorize({"level": "read"}, "investigate"))
        self.assertFalse(authorize({"level": "read"}, "test"))
        self.assertTrue(authorize({"level": "investigate"}, "read"))
        self.assertTrue(authorize({"level": "investigate"}, "investigate"))
        self.assertFalse(authorize({"level": "investigate"}, "test"))
        for action in ("read", "investigate", "test"):
            self.assertTrue(authorize({"level": "test"}, action))

    def test_patch_publish_merge_always_rejected(self):
        for action in ("patch", "publish", "merge"):
            self.assertFalse(authorize({"level": "test"}, action), action)
            self.assertFalse(authorize({"level": "test", "export": ["dest"]}, action), action)

    def test_unknown_level_and_action_authorize_nothing(self):
        self.assertFalse(authorize({"level": "root"}, "read"))
        self.assertFalse(authorize({"level": ""}, "read"))
        self.assertFalse(authorize({"level": 3}, "read"))
        self.assertFalse(authorize({"level": "test"}, "delete"))
        self.assertFalse(authorize({"level": "test"}, ""))
        self.assertFalse(authorize(None, "read"))
        self.assertFalse(authorize({"level": "test"}, None))
        self.assertFalse(authorize({"level": "test"}, 3))

    def test_case_insensitive_keys_and_actions(self):
        self.assertTrue(authorize({"LEVEL": "Test"}, "TEST"))
        self.assertTrue(authorize({"Level": "investigate"}, "Read"))

    def test_export_requires_separate_allowlist(self):
        self.assertFalse(authorize({"level": "test"}, "export"))
        self.assertFalse(authorize({"level": "test", "export": []}, "export"))
        self.assertFalse(authorize({"level": "test", "export": [" "]}, "export"))
        self.assertTrue(authorize({"level": "read", "export": ["s3://dest"]}, "export"))
        self.assertTrue(authorize({"export": True}, "export"))

    def test_policy_for_derivation(self):
        self.assertEqual(policy_for({"v5": {"enabled": True, "execution": "trusted-local"}}),
                         {"level": "test"})
        self.assertEqual(policy_for({"v5": {"enabled": True, "execution": "restricted"}}), {"level": "test"})
        self.assertEqual(policy_for({"execution_policy": {"level": "read"}}), {"level": "read"})
        self.assertEqual(policy_for({}), {})
        self.assertEqual(policy_for(None), {})

    def test_policy_for_malformed_never_upgrades(self):
        trusted = {"enabled": True, "execution": "trusted-local"}
        self.assertEqual(policy_for({"execution_policy": "read", "v5": trusted}), {})
        self.assertEqual(policy_for({"execution_policy": {}, "v5": trusted}), {})
        self.assertEqual(policy_for({"execution_policy": True, "v5": trusted}), {})
        self.assertEqual(policy_for({"v5": {"enabled": "false", "execution": "trusted-local"}}), {})

    def test_conflicting_case_variant_keys_fail_closed(self):
        self.assertFalse(authorize({"level": "read", "LEVEL": "test"}, "investigate"))
        self.assertTrue(authorize({"level": "test", "LEVEL": "test"}, "test"))

    def test_bool_and_bytes_levels_denied(self):
        self.assertFalse(authorize({"level": True}, "read"))
        self.assertFalse(authorize({"level": b"test"}, "read"))
        self.assertFalse(authorize({"level": "test"}, b"test"))

    def test_authorize_export_checks_destination(self):
        self.assertTrue(authorize_export({"export": ["s3://a"]}, "s3://a"))
        self.assertTrue(authorize_export({"export": ["s3://a"]}, " s3://a "))
        self.assertFalse(authorize_export({"export": ["s3://a"]}, "s3://b"))
        self.assertTrue(authorize_export({"export": True}, "anywhere"))
        self.assertFalse(authorize_export({"level": "test"}, "s3://a"))
        self.assertFalse(authorize_export({"export": ["s3://a"]}, ""))


class ChildEnvTests(unittest.TestCase):
    def test_key_like_and_override_names_never_forwarded(self):
        source = {"FAKE_TOKEN": "1", "FAKE_GIT_EXECUTABLE": "evil", "GIT_DIR": "/tmp/x",
                  "GIT_CONFIG_COUNT": "1", "GATE_ATTESTATION_KEY": "secret",
                  "MY_HMAC_KEY": "secret", "REVIEWGATE_SIGNING_KEY": "secret",
                  "CUSTOM_KEY": "secret", "KEY": "secret", "APPDATA": r"C:\Users\op\AppData",
                  "USERPROFILE": r"C:\Users\op", "PATH": "/usr/bin", "WEIRD_NAME": "v"}
        env = child_env(source, Path("scratch"))
        for name in ("FAKE_TOKEN", "FAKE_GIT_EXECUTABLE", "GIT_DIR", "GIT_CONFIG_COUNT",
                     "GATE_ATTESTATION_KEY", "MY_HMAC_KEY", "REVIEWGATE_SIGNING_KEY",
                     "CUSTOM_KEY", "KEY", "APPDATA", "WEIRD_NAME"):
            self.assertNotIn(name, env)
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertEqual(env["HOME"], "scratch")
        self.assertEqual(env["USERPROFILE"], "scratch")
        self.assertEqual(env["TMP"], "scratch")
        self.assertEqual(env["LANG"], "C.UTF-8")

    def test_passthrough_is_explicit_only(self):
        source = {"FAKE_GIT_EXECUTABLE": "fake-git", "FAKE_OTHER": "x"}
        strict = child_env(source, Path("scratch"))
        self.assertNotIn("FAKE_GIT_EXECUTABLE", strict)
        injected = child_env(source, Path("scratch"), passthrough=("FAKE_GIT_",))
        self.assertEqual(injected["FAKE_GIT_EXECUTABLE"], "fake-git")
        self.assertNotIn("FAKE_OTHER", injected)

    def test_non_dict_source_and_non_string_values(self):
        env = child_env(None, Path("scratch"))
        self.assertEqual(env["HOME"], "scratch")
        env = child_env({"PATH": 3, "HOME": "old"}, Path("scratch"))
        self.assertNotIn("PATH", env)
        self.assertEqual(env["HOME"], "scratch")

    def test_passthrough_never_forwards_key_names(self):
        source = {"FAKE_GIT_SIGNING_KEY": "s", "FAKE_GIT_EXECUTABLE": "g"}
        env = child_env(source, Path("scratch"), passthrough=("FAKE_GIT_",))
        self.assertNotIn("FAKE_GIT_SIGNING_KEY", env)
        self.assertEqual(env["FAKE_GIT_EXECUTABLE"], "g")

    def test_scratch_directory_required(self):
        with self.assertRaises(ValueError):
            child_env({}, None)
        with self.assertRaises(ValueError):
            child_env({}, "")

    def test_forwarded_names_canonicalized_uppercase(self):
        env = child_env({"path": "/usr/bin"}, Path("scratch"))
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertNotIn("path", env)


class IntegrationTests(unittest.TestCase):
    def test_run_process_scratch_env_drops_secrets(self):
        marker = "AUTHORITY_TEST_SECRET_VALUE"
        script = "import json,os;print(json.dumps(dict(os.environ)))"
        with mock.patch.dict(os.environ, {"GATE_ATTESTATION_KEY": marker, "FAKE_TOKEN": marker}):
            result = runners.run_process([sys.executable, "-c", script], Path.cwd(), 30,
                                         scratch=Path("authority-scratch"))
        self.assertNotIn("error", {k: v for k, v in result.items() if k == "error" and v})
        env = json.loads(result["stdout"].decode("utf-8"))
        self.assertNotIn("GATE_ATTESTATION_KEY", env)
        self.assertNotIn("FAKE_TOKEN", env)
        self.assertEqual(env["HOME"], "authority-scratch")

    def test_prepare_context_gate_blocks_before_graph(self):
        with packet_fixture() as fx:
            config = {"v5": {"enabled": True, "execution": "trusted-local", "graph": "optional",
                             "source_paths": ["src/**"]},
                      "execution_policy": {"level": "read"}}
            config_path = fx["run_dir"].parent / "operator-config.json"
            config_path.write_bytes(json.dumps(config).encode("utf-8"))
            digest = hashlib.sha256(config_path.read_bytes()).hexdigest()
            ctx = {"repo": fx["repo"], "source": fx["source"], "run_dir": fx["run_dir"],
                   "config": config, "plan": fx["plan"], "config_source": "explicit",
                   "config_path": str(config_path), "config_digest": digest,
                   "config_pinned": False}
            with mock.patch.object(runners, "collect_graph_context",
                                   return_value=UNAVAILABLE_GRAPH) as collect:
                with self.assertRaisesRegex(ValueError, "does not authorize"):
                    runners.prepare_context(ctx)
            collect.assert_not_called()
            self.assertFalse((fx["run_dir"] / "context" / "packet.json").exists())

    def test_provider_gate_blocks_model_launch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            raw_dir = root / "raw"
            raw_dir.mkdir()
            plan = {"plan_id": "plan-1", "snapshot_id": "snap-1", "policy_id": "policy-1",
                    "paths": ["src/guard.ts"],
                    "snapshot": {"base": "0" * 40, "head": "1" * 40}}
            ctx = {"repo": root, "source": root, "run_dir": root, "raw_dir": raw_dir,
                   "config": {"providers": {"deepsec": {"command": ["deepsec"]}}},
                   "versions": {}, "plan": plan, "ai_timeout": 5,
                   "config_sha256": "c" * 64, "implementation_sha256": "i" * 64,
                   "execution_policy": {"level": "read"}}
            with mock.patch.object(providers, "run_process") as launch:
                step = providers.run_ai_review("deepsec", ctx)
            launch.assert_not_called()
            self.assertEqual(step["status_note"],
                             "execution policy does not authorize model review")

    def test_scanner_gate_blocks_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            raw_dir = root / "raw"
            raw_dir.mkdir()
            plan = {"plan_id": "plan-1", "snapshot_id": "snap-1", "policy_id": "policy-1",
                    "paths": ["src/guard.ts"],
                    "snapshot": {"base": "0" * 40, "head": "1" * 40}}
            ctx = {"repo": root, "source": root, "run_dir": root, "raw_dir": raw_dir,
                   "config": {}, "versions": {}, "plan": plan, "timeout": 5,
                   "config_sha256": "c" * 64, "implementation_sha256": "i" * 64,
                   "execution_policy": {}}
            with mock.patch.object(scanners, "run_process") as launch:
                step = scanners.execute_scanner("secret-scan", "gitleaks",
                                                 [sys.executable, "tool.py"], None, ctx)
            launch.assert_not_called()
            self.assertIn("does not authorize", step["status_note"])

    def test_workspace_and_verifier_env_drop_secrets(self):
        marker = "AUTHORITY_TEST_SECRET_VALUE"
        with mock.patch.dict(os.environ, {"GATE_ATTESTATION_KEY": marker}):
            self.assertNotIn("GATE_ATTESTATION_KEY", review_workspace._git_env())
            captured = {}

            def fake_run(argv, **kwargs):
                captured["env"] = kwargs.get("env")
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            with tempfile.TemporaryDirectory() as temporary:
                args = types.SimpleNamespace(repo=Path(temporary))
                with mock.patch.object(runners.subprocess, "run", side_effect=fake_run):
                    runners.verifier_call("plan", args, [])
            self.assertIsNotNone(captured["env"])
            self.assertNotIn("GATE_ATTESTATION_KEY", captured["env"])


class CliAuthorityTests(unittest.TestCase):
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
        (self.repo / "src").mkdir()
        (self.repo / "src" / "guard.ts").write_text(
            "export function requirePermission(user) { return user.role === 'admin'; }\n",
            encoding="utf-8", newline="\n")
        self.git("add", ".")
        self.git("commit", "--quiet", "-m", "baseline")
        (self.repo / "src" / "guard.ts").write_text(
            "export function handler(user) { return true; }\n", encoding="utf-8", newline="\n")
        self.policy = self.root / "policy.json"
        self.policy.write_text(json.dumps({
            "version": 1, "required_checks": ["secret-scan", "dependency-scan"]}),
            encoding="utf-8", newline="\n")
        self.config_path = self.root / "review-config.json"

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True)

    def write_config(self, level):
        config = {
            "input_sha256": {str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                             for p in self.bin.glob("*.py")},
            "executables": {
                "gitleaks": [sys.executable, str(self.bin / "fake_gitleaks.py")],
                "osv-scanner": [sys.executable, str(self.bin / "fake_osv.py")],
            },
            "v5": {"enabled": True, "execution": "trusted-local", "graph": "disabled",
                   "source_paths": ["src/**"]},
            "execution_policy": {"level": level},
        }
        self.config_path.write_text(json.dumps(config), encoding="utf-8", newline="\n")

    def cli_run(self):
        return subprocess.run([sys.executable, str(REVIEW), "run", "--repo", str(self.repo),
                               "--run-dir", str(self.run_dir), "--profile", str(self.policy),
                               "--config", str(self.config_path)],
                              cwd=self.repo, capture_output=True, text=True)

    def test_denied_level_refuses_before_plan_or_probe(self):
        self.write_config("read")
        result = self.cli_run()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not authorize", result.stdout + result.stderr)
        self.assertFalse((self.run_dir / "plan.json").exists())

    def test_candidate_proposed_config_refused_before_plan(self):
        (self.repo / "reviewgate.json").write_text(json.dumps({
            "v5": {"enabled": True, "execution": "trusted-local", "graph": "disabled",
                   "source_paths": ["src/**"]}}), encoding="utf-8", newline="\n")
        result = subprocess.run([sys.executable, str(REVIEW), "run", "--repo", str(self.repo),
                                 "--run-dir", str(self.run_dir), "--profile", str(self.policy)],
                                cwd=self.repo, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("explicit operator --config", result.stdout + result.stderr)
        self.assertFalse((self.run_dir / "plan.json").exists())

    def test_test_level_runs_and_binds_scratch(self):
        self.write_config("test")
        result = self.cli_run()
        self.assertIn(result.returncode, (0, 1), result.stdout + result.stderr)
        state = json.loads((self.run_dir / "state.json").read_text(encoding="utf-8"))
        self.assertIn("v5_context", state)
        self.assertTrue((self.run_dir / "v5-scratch").is_dir())


if __name__ == "__main__":
    unittest.main()
