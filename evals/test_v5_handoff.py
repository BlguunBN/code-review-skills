import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills/code-quality-gate/scripts"
REVIEW = SCRIPTS / "review.py"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import providers
import runners
import store
from review_context import receipt
from test_v5_packet import packet_fixture
from test_cli_v4 import FAKE_GITLEAKS, FAKE_OSV

UNAVAILABLE_GRAPH = {"status": "unavailable", "version": "0.29.0", "generation": None,
                     "edges": [], "omissions": [{"reason": "no stable generation"}]}


def v5_config(source_paths=("src/**",), graph="optional", execution="trusted-local"):
    return {"v5": {"enabled": True, "execution": execution, "graph": graph,
                   "source_paths": list(source_paths)}}


def preview_run(fixture, graph, config, config_source="explicit", run_dir=None, config_path=None):
    """In-process prepare_context + handoff, mirroring the plan snippet."""
    run_dir = run_dir or fixture["run_dir"]
    if config_path is None:
        config_path = run_dir.parent / "operator-config.json"
        payload = json.dumps(config).encode("utf-8")
        config_path.write_bytes(payload)
    digest = hashlib.sha256(Path(config_path).read_bytes()).hexdigest()
    ctx = {"repo": fixture["repo"], "source": fixture["source"], "run_dir": run_dir,
           "config": config, "plan": fixture["plan"], "config_source": config_source,
           "config_path": str(config_path), "config_digest": digest, "config_pinned": False}
    with mock.patch.object(runners, "collect_graph_context", return_value=graph):
        info = runners.prepare_context(ctx)
    if info is None:
        return {"status": None, "sha256": None, "handoff": "", "credited_as_review": False, "info": None}
    state = {"v5_context": {**info, "graph_reference": "context/graph-receipt.json",
                            "policy_id": fixture["plan"].get("policy_id")}}
    (run_dir / "state.json").write_text(json.dumps(state), encoding="utf-8", newline="\n")
    store.do_handoff(SimpleNamespace(run_dir=run_dir, config=None, kind="primary"))
    handoff = (run_dir / "handoff-primary.md").read_text(encoding="utf-8")
    return {"status": info["status"], "sha256": info["sha256"], "handoff": handoff,
            "credited_as_review": False, "info": info}


class PreviewTests(unittest.TestCase):
    def test_unavailable_graph_disclosed_and_hashed(self):
        with packet_fixture() as fx:
            result = preview_run(fx, UNAVAILABLE_GRAPH, v5_config())
            self.assertEqual(result["status"], "unavailable")
            self.assertFalse(result["credited_as_review"])
            self.assertIn(result["sha256"], result["handoff"])
            self.assertIn("not a review", result["handoff"])
            packet = (fx["run_dir"] / "context" / "packet.json").read_bytes()
            self.assertEqual(hashlib.sha256(packet).hexdigest(), result["sha256"])
            decoded = json.loads(packet)
            self.assertEqual(decoded["mode"], "DEEP")

    def test_required_graph_unavailable_refuses(self):
        with packet_fixture() as fx:
            with self.assertRaises(ValueError):
                preview_run(fx, UNAVAILABLE_GRAPH, v5_config(graph="required"))

    def test_disabled_feature_writes_nothing(self):
        with packet_fixture() as fx:
            result = preview_run(fx, UNAVAILABLE_GRAPH, {"v5": {"enabled": False}})
            self.assertIsNone(result["info"])
            self.assertFalse((fx["run_dir"] / "context").exists())

    def test_changed_allowlist_changes_packet(self):
        with packet_fixture() as fx:
            metadata_only = preview_run(fx, UNAVAILABLE_GRAPH, v5_config(source_paths=[]))
            with_allow = preview_run(fx, UNAVAILABLE_GRAPH, v5_config(source_paths=["src/guard.ts"]))
            self.assertNotEqual(metadata_only["sha256"], with_allow["sha256"])
            packet = json.loads((fx["run_dir"] / "context" / "packet.json").read_bytes())
            self.assertTrue(packet["excerpts"])

    def test_auto_discovered_config_refused(self):
        with packet_fixture() as fx:
            with self.assertRaises(ValueError):
                preview_run(fx, UNAVAILABLE_GRAPH, v5_config(), config_source="candidate-proposed")

    def test_restricted_execution_refused(self):
        with packet_fixture() as fx:
            with self.assertRaises(ValueError):
                preview_run(fx, UNAVAILABLE_GRAPH, v5_config(execution="restricted"))

    def test_required_complete_graph_accepted(self):
        complete = {"status": "complete", "version": "9.9.9", "generation": "gen-1",
                    "edges": [], "omissions": []}
        with packet_fixture() as fx:
            result = preview_run(fx, complete, v5_config(graph="required"))
            self.assertEqual(result["status"], "complete")

    def test_preview_exposes_graph_coverage_and_packet_stats(self):
        complete = {"status": "complete", "version": "9.9.9", "generation": "gen-1",
                    "edges": [], "omissions": [],
                    "coverage": {"status": "complete", "qualified": True,
                                 "contract_version": "9.9.9",
                                 "languages": ["typescript"]}}
        with packet_fixture() as fx:
            result = preview_run(fx, complete, v5_config(graph="required"))
            info = result["info"]
            self.assertTrue(info["graph_coverage"]["qualified"])
            self.assertEqual(info["graph_coverage"]["languages"], ["typescript"])
            self.assertGreater(info["packet_stats"]["bytes"], 0)
            self.assertEqual(info["packet_stats"]["graph_coverage"]["status"], "complete")
            self.assertIn("graph_coverage", info["packet_stats"])

    def test_missing_packet_detected(self):
        with packet_fixture() as fx:
            result = preview_run(fx, UNAVAILABLE_GRAPH, v5_config())
            (fx["run_dir"] / "context" / "packet.json").unlink()
            state = json.loads((fx["run_dir"] / "state.json").read_text(encoding="utf-8"))
            with self.assertRaises(ValueError):
                store.verify_context_packet(fx["run_dir"], state, fx["plan"])
            self.assertTrue(result["sha256"])

    def test_malformed_context_fails_closed(self):
        with packet_fixture() as fx:
            with self.assertRaises(ValueError):
                store.verify_context_packet(fx["run_dir"], {"v5_context": {}})
            with self.assertRaises(ValueError):
                store.verify_context_packet(fx["run_dir"], {"v5_context": "x"})

    def test_run_dir_inside_repo_refused(self):
        with packet_fixture() as fx:
            with self.assertRaises(ValueError):
                preview_run(fx, UNAVAILABLE_GRAPH, v5_config(), run_dir=fx["repo"] / "run")

    def test_in_repo_unpinned_config_refused(self):
        with packet_fixture() as fx:
            inside = fx["repo"] / "reviewgate.json"
            inside.write_text(json.dumps(v5_config()), encoding="utf-8", newline="\n")
            with self.assertRaises(ValueError):
                preview_run(fx, UNAVAILABLE_GRAPH, v5_config(), config_path=inside)


class CliHandoffTests(unittest.TestCase):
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
        self.write_config(["src/**"])

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True)

    def write_config(self, source_paths):
        config = {
            "input_sha256": {str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                             for p in self.bin.glob("*.py")},
            "executables": {
                "gitleaks": [sys.executable, str(self.bin / "fake_gitleaks.py")],
                "osv-scanner": [sys.executable, str(self.bin / "fake_osv.py")],
            },
        }
        if source_paths is not None:
            config["v5"] = {"enabled": True, "execution": "trusted-local", "graph": "disabled",
                            "source_paths": source_paths}
        self.config_path.write_text(json.dumps(config), encoding="utf-8", newline="\n")

    def cli(self, *args):
        return subprocess.run([sys.executable, str(REVIEW), *args],
                              cwd=self.repo, capture_output=True, text=True)

    def run_clean(self, *extra):
        return self.cli("run", "--repo", self.repo, "--run-dir", self.run_dir,
                        "--profile", self.policy, "--config", self.config_path, *extra)

    def ingest_payload(self, packet_sha256):
        plan = json.loads((self.run_dir / "plan.json").read_text(encoding="utf-8"))
        artifact = self.run_dir / "raw" / "primary.json"
        artifact.write_text("{}\n", encoding="utf-8", newline="\n")
        payload = {"snapshot_id": plan["snapshot_id"], "plan_id": plan["plan_id"],
                   "evidence": "Fixture packet review.", "coverage_paths": plan["paths"],
                   "findings": [],
                   "execution": {"reference": "primary/run-1", "tool": "host", "tool_version": "fixture",
                                 "outcome": "passed", "exit_code": 0,
                                 "artifacts": [{"reference": "raw/primary.json",
                                                "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}]}}

        if packet_sha256 is not None:
            payload["packet_sha256"] = packet_sha256
        target = self.root / "ingest.json"
        target.write_text(json.dumps(payload), encoding="utf-8", newline="\n")
        return target

    def ingest(self, packet_sha256):
        return self.cli("ingest-review", "--repo", self.repo, "--run-dir", self.run_dir,
                        "--file", str(self.ingest_payload(packet_sha256)),
                        "--reviewer", "packet-reviewer", "--role", "primary")

    def test_run_binds_packet_and_ingest_requires_digest(self):
        ran = self.run_clean()
        self.assertIn(ran.returncode, (0, 1), ran.stderr)
        state = json.loads((self.run_dir / "state.json").read_text(encoding="utf-8"))
        info = state["v5_context"]
        packet = (self.run_dir / "context" / "packet.json").read_bytes()
        self.assertEqual(hashlib.sha256(packet).hexdigest(), info["sha256"])
        self.assertEqual(json.loads(packet)["mode"], "DEEP")
        self.assertEqual(info["graph_reference"], "context/graph-receipt.json")
        for step in state["steps"].values():
            self.assertEqual(step.get("packet_sha256"), info["sha256"])
        refused = self.ingest("0" * 64)
        self.assertNotEqual(refused.returncode, 0, refused.stdout)
        accepted = self.ingest(info["sha256"])
        self.assertIn(accepted.returncode, (0, 1), accepted.stderr)
        state = json.loads((self.run_dir / "state.json").read_text(encoding="utf-8"))
        records = state["reviews_ingested"]
        self.assertEqual(records[-1]["packet_sha256"], info["sha256"])

    def test_old_digest_invalidated_on_rerun_and_tamper_detected(self):
        self.run_clean()
        state = json.loads((self.run_dir / "state.json").read_text(encoding="utf-8"))
        first_sha = state["v5_context"]["sha256"]
        self.ingest(first_sha)
        self.write_config([])
        self.run_clean()
        state = json.loads((self.run_dir / "state.json").read_text(encoding="utf-8"))
        self.assertNotEqual(state["v5_context"]["sha256"], first_sha)
        self.assertEqual(state.get("reviews_ingested", []), [])
        packet_path = self.run_dir / "context" / "packet.json"
        packet_path.write_bytes(packet_path.read_bytes() + b" ")
        handoff = self.cli("handoff", "--run-dir", self.run_dir, "--kind", "primary")
        self.assertNotEqual(handoff.returncode, 0, handoff.stdout)

    def test_legacy_run_plain_ingest_ok_packet_claim_refused(self):
        self.write_config(None)
        ran = self.run_clean()
        self.assertIn(ran.returncode, (0, 1), ran.stderr)
        state = json.loads((self.run_dir / "state.json").read_text(encoding="utf-8"))
        self.assertNotIn("v5_context", state)
        claimed = self.ingest("0" * 64)
        self.assertNotEqual(claimed.returncode, 0, claimed.stdout)
        plain = self.ingest(None)
        self.assertIn(plain.returncode, (0, 1), plain.stderr)

    def test_disable_on_rerun_clears_context_and_packet_imports(self):
        self.run_clean()
        state = json.loads((self.run_dir / "state.json").read_text(encoding="utf-8"))
        self.ingest(state["v5_context"]["sha256"])
        self.write_config(None)
        self.run_clean()
        state = json.loads((self.run_dir / "state.json").read_text(encoding="utf-8"))
        self.assertNotIn("v5_context", state)
        self.assertEqual(state.get("reviews_ingested", []), [])

    def test_legacy_import_dropped_when_v5_enabled_on_rerun(self):
        self.write_config(None)
        self.run_clean()
        plain = self.ingest(None)
        self.assertIn(plain.returncode, (0, 1), plain.stderr)
        state = json.loads((self.run_dir / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(len(state["reviews_ingested"]), 1)
        self.write_config(["src/**"])
        self.run_clean()
        state = json.loads((self.run_dir / "state.json").read_text(encoding="utf-8"))
        self.assertIn("v5_context", state)
        self.assertEqual(state.get("reviews_ingested", []), [])


class ProviderSupportTests(unittest.TestCase):
    def test_missing_provider_records_unsupported_delivery(self):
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
                   "packet_sha256": "a" * 64}
            missing = {"exit_code": None, "stdout": b"", "stderr": b"",
                       "seconds": 0.01, "error": "missing"}
            with mock.patch.object(providers, "run_process", return_value=missing):
                step = providers._run_ai_review_inner("deepsec", ctx)
            self.assertEqual(step["packet_sha256"], "a" * 64)
            self.assertEqual(step["context_delivery"], "unsupported")


if __name__ == "__main__":
    unittest.main()
