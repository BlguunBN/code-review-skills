import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills/code-quality-gate/scripts"
REVIEW = SCRIPTS / "review.py"
sys.path.insert(0, str(SCRIPTS))

import review_workspace
from impact import analyze
from review_context import pack, pack_with_stats, receipt


@contextmanager
def packet_fixture():
    """Synthetic repo with a removed guard, an oversized multibyte hunk and a
    private file. Yields pack() arguments plus the intermediates."""
    files = {
        "src/guard.ts": "export function requirePermission(user) {\n  return user.role === 'admin';\n}\n",
        "src/callers.ts": "import { requirePermission } from './guard';\nexport function handler(user) { return requirePermission(user); }\n",
        "src/data.ts": "export function load() { return db.query('SELECT'); }\n",
        "src/helper_a.ts": "export function helper() { return 1; }\n",
        "src/lib/helper.ts": "export function helper() { return 2; }\n",
        "src/big.ts": "export const big = 'x';\n",
        "src/private.ts": "// filler 1\n// filler 2\n// filler 3\n// filler 4\n// filler 5\n// filler 6\n// filler 7\n// filler 8\n// filler 9\nexport const token = 'PRIVATE_SENTINEL';\n",
    }
    changes = {
        "src/guard.ts": "export function handler(user) { return true; }\n",
        "src/big.ts": "export const big = '" + "é" * 3000 + "';\n",
        "src/private.ts": "// changed filler 1\n// filler 2\n// filler 3\n// filler 4\n// filler 5\n// filler 6\n// filler 7\n// filler 8\n// filler 9\nexport const token = 'PRIVATE_SENTINEL';\n",
    }
    graph = {
        "status": "complete", "version": "9.9.9", "generation": "gen-1",
        "inventory_sha256": "f" * 64,
        "edges": [
            {"kind": "calls", "from_path": "src/callers.ts", "from_line": 2,
             "to_path": "src/guard.ts", "to_line": 1, "confidence": "certain"},
            {"kind": "tests", "from_path": "src/guard.ts", "from_line": 1,
             "to_path": "src/guard.test.ts", "to_line": 5, "confidence": "certain"},
            {"kind": "reads", "from_path": "src/data.ts", "from_line": 1,
             "to_path": "src/guard.ts", "to_line": 1, "confidence": "certain"},
            {"kind": "calls", "from_path": "src/helper_a.ts", "from_line": 1,
             "to_path": "src/guard.ts", "to_line": 1, "confidence": "likely"},
            {"kind": "calls", "from_path": "src/lib/helper.ts", "from_line": 1,
             "to_path": "src/guard.ts", "to_line": 1, "confidence": "likely"},
            {"kind": "calls", "from_path": "../outside.ts", "from_line": 1,
             "to_path": "src/guard.ts", "to_line": 1, "confidence": "certain"},
            {"kind": "calls", "from_path": ".env.local", "from_line": 1,
             "to_path": "src/guard.ts", "to_line": 1, "confidence": "certain"},
            {"kind": "calls"},
        ],
        "omissions": [{"reason": "graph test omission"}],
    }
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        repo = root / "repo"
        repo.mkdir()

        def git(*args):
            return subprocess.check_output(["git", "-C", str(repo), *args], text=True,
                                           stderr=subprocess.PIPE)

        def write(relative, content):
            target = repo / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8", newline="\n")

        git("init", "-q", "--initial-branch=main")
        git("config", "user.name", "Packet fixture")
        git("config", "user.email", "fixture@example.invalid")
        git("config", "commit.gpgsign", "false")
        git("config", "core.autocrlf", "false")
        git("config", "core.hooksPath", str(root / "empty-hooks"))
        for relative, content in files.items():
            write(relative, content)
        git("add", ".")
        git("commit", "-qm", "Baseline")
        for relative, content in changes.items():
            write(relative, content)

        run_dir = root / "run"
        planned = subprocess.run([sys.executable, str(REVIEW), "plan", "--repo", str(repo),
                                  "--run-dir", str(run_dir), "--scope", "working"],
                                 cwd=repo, text=True, capture_output=True)
        if planned.returncode != 0:
            raise AssertionError(f"production plan failed: {planned.stderr}")
        plan = json.loads((run_dir / "plan.json").read_text(encoding="utf-8"))
        source = review_workspace.materialize(repo, plan, run_dir)
        analysis = analyze(plan, source, graph)
        allow = ["src/guard.ts", "src/callers.ts", "src/big.ts", "src/data.ts",
                 "src/helper_a.ts", "src/lib/helper.ts"]
        yield {"args": (plan, graph, analysis, source, allow), "plan": plan,
               "graph": graph, "analysis": analysis, "source": source, "allow": allow,
               "repo": repo, "run_dir": run_dir}


def omission_reasons(packet):
    return {entry["reason"] for entry in packet["omissions"]}


class PacketTests(unittest.TestCase):
    def test_bounded_and_deterministic(self):
        with packet_fixture() as fx:
            raw = pack(*fx["args"], limit=2048)
            self.assertLessEqual(len(raw), 2048)
            self.assertEqual(raw, pack(*fx["args"], limit=2048))

    def test_no_private_sentinel_and_omissions_disclosed(self):
        with packet_fixture() as fx:
            for limit in (2048, 32768):
                raw = pack(*fx["args"], limit=limit)
                self.assertNotIn(b"PRIVATE_SENTINEL", raw)
            packet = json.loads(pack(*fx["args"], limit=32768))
            self.assertTrue(packet["omissions"])
            self.assertIn("excerpt-excluded:src/private.ts", omission_reasons(packet))
            self.assertIn("graph test omission", omission_reasons(packet))

    def test_generation_and_timing_do_not_change_packet(self):
        with packet_fixture() as fx:
            graph2 = copy.deepcopy(fx["graph"])
            graph2["generation"] = "gen-2"
            graph2["seconds"] = 12.3
            raw1 = pack(fx["plan"], fx["graph"], fx["analysis"], fx["source"], fx["allow"])
            raw2 = pack(fx["plan"], graph2, fx["analysis"], fx["source"], fx["allow"])
            self.assertEqual(raw1, raw2)

    def test_ranking_drops_lowest_first_without_partial_excerpt(self):
        with packet_fixture() as fx:
            raw = pack(*fx["args"], limit=2048)
            self.assertIn(b"requirePermission", raw)
            self.assertNotIn("é" * 100, raw.decode("utf-8"))
            reasons = omission_reasons(json.loads(raw))
            self.assertTrue(any(reason.startswith("dropped:") for reason in reasons))

    def test_homonymous_helpers_kept_distinct(self):
        with packet_fixture() as fx:
            packet = json.loads(pack(*fx["args"], limit=32768))
            sources = {edge["from_path"] for edge in packet["edges"]}
            self.assertIn("src/helper_a.ts", sources)
            self.assertIn("src/lib/helper.ts", sources)

    def test_traversal_forbidden_and_malformed_edges_dropped(self):
        with packet_fixture() as fx:
            raw = pack(*fx["args"], limit=32768)
            self.assertNotIn(b"../outside", raw)
            self.assertNotIn(b".env", raw)
            reasons = omission_reasons(json.loads(raw))
            self.assertIn("edge-invalid", reasons)
            self.assertTrue(any(reason.startswith("edge-forbidden") for reason in reasons))

    def test_metadata_exceeding_limit_raises(self):
        with packet_fixture() as fx:
            with self.assertRaises(ValueError):
                pack(*fx["args"], limit=32)

    def test_empty_allowlist_is_metadata_only(self):
        with packet_fixture() as fx:
            packet = json.loads(pack(fx["plan"], fx["graph"], fx["analysis"], fx["source"], []))
            self.assertEqual(packet["excerpts"], [])
            self.assertTrue(packet["anchors"])
            self.assertIn("excerpt-excluded:src/guard.ts", omission_reasons(packet))

    def test_guard_excerpt_is_untrusted_with_old_and_new_text(self):
        with packet_fixture() as fx:
            packet = json.loads(pack(*fx["args"], limit=32768))
            guard = [item for item in packet["excerpts"] if item["path"] == "src/guard.ts"]
            self.assertEqual(len(guard), 1)
            self.assertEqual(guard[0]["trust"], "untrusted")
            self.assertTrue(any("requirePermission(user)" in line for line in guard[0]["old"]["lines"]))
            self.assertTrue(any("return true" in line for line in guard[0]["new"]["lines"]))

    def test_unavailable_graph_disclosed(self):
        with packet_fixture() as fx:
            empty = {"status": "unavailable", "version": None, "generation": None,
                     "inventory_sha256": None, "edges": [], "omissions": [{"reason": "disabled"}]}
            packet = json.loads(pack(fx["plan"], empty, fx["analysis"], fx["source"], fx["allow"]))
            self.assertEqual(packet["graph_status"], "unavailable")
            self.assertEqual(packet["edges"], [])
            self.assertIn("disabled", omission_reasons(packet))

    def test_forbidden_path_shapes_never_excerpt(self):
        plan = {"plan_id": "p1", "snapshot_id": "s1", "mode": "STANDARD"}
        forbidden = [".envrc", "prod.env", "certs/server.key.bak",
                     ".GIT/config", "secrets/api_key.txt", "credentials.json"]
        hunks = [{"path": p, "old_start": 1, "old_count": 1, "new_start": 1,
                  "new_count": 0, "removed": ["FORBIDDENMARKER"], "added": [],
                  "signals": []} for p in forbidden]
        hunks.append({"path": "src/ok.ts", "old_start": 1, "old_count": 1,
                      "new_start": 1, "new_count": 0, "removed": ["old line"],
                      "added": [], "signals": []})
        analysis = {"mode": "STANDARD", "signals": [], "hunks": hunks, "omissions": []}
        graph = {"status": "unavailable", "version": None, "generation": None,
                 "inventory_sha256": None, "edges": [], "omissions": []}
        raw = pack(plan, graph, analysis, None, ["*"])
        self.assertNotIn(b"FORBIDDENMARKER", raw)
        packet = json.loads(raw)
        counted = sum(o["count"] for o in packet["omissions"]
                      if o["reason"] == "excerpt-forbidden")
        self.assertEqual(counted, len(forbidden))
        # Omission reasons are path-less: forbidden paths appear only as anchor metadata.
        self.assertEqual(omission_reasons(packet), {"excerpt-forbidden"})
        self.assertIn(b"old line", raw)  # allowed file still excerpts

    def test_drive_path_edge_dropped(self):
        plan = {"plan_id": "p1", "snapshot_id": "s1", "mode": "STANDARD"}
        analysis = {"mode": "STANDARD", "signals": [], "hunks": [], "omissions": []}
        graph = {"status": "complete", "version": "1", "generation": "g1",
                 "inventory_sha256": None,
                 "edges": [{"kind": "caller", "from_path": "C:/evil/x.ts",
                            "from_line": 1, "to_path": "src/ok.ts", "to_line": 1,
                            "confidence": "certain"}],
                 "omissions": []}
        packet = json.loads(pack(plan, graph, analysis, None, []))
        self.assertEqual(packet["edges"], [])
        self.assertIn("edge-invalid", omission_reasons(packet))

    def test_packet_stats_and_graph_coverage_are_deterministic(self):
        with packet_fixture() as fx:
            raw, stats = pack_with_stats(*fx["args"], limit=32768)
            self.assertEqual(stats["bytes"], len(raw))
            self.assertTrue(stats["token_estimate"])
            self.assertEqual(stats["estimated_tokens"], (len(raw) + 3) // 4)
            self.assertTrue(stats["excerpts"] >= 1)
            self.assertTrue(stats["edges"] >= 1)
            self.assertFalse(stats["graph_coverage"]["qualified"])
            self.assertEqual(raw, pack_with_stats(*fx["args"], limit=32768)[0])
            graph = copy.deepcopy(fx["graph"])
            graph["coverage"] = {"status": "complete", "qualified": True,
                                 "contract_version": "9.9.9",
                                 "languages": ["typescript", "sql"]}
            raw2, stats2 = pack_with_stats(fx["plan"], graph, fx["analysis"],
                                           fx["source"], fx["allow"])
            self.assertTrue(stats2["graph_coverage"]["qualified"])
            self.assertEqual(stats2["graph_coverage"]["languages"], ["sql", "typescript"])
            packet2 = json.loads(raw2)
            self.assertTrue(packet2["graph_coverage"]["qualified"])

    def test_context_relevance_matches_ground_truth_fixture(self):
        truth = json.loads((ROOT / "evals/fixtures/v5-impact-truth.json").read_text(encoding="utf-8"))
        guard = next(case for case in truth["cases"]
                     if case["id"] == "ts-removed-authorization-guard")
        with packet_fixture() as fx:
            packet = json.loads(pack(*fx["args"], limit=32768))
            excerpt_paths = {item["path"] for item in packet["excerpts"]}
            edge_paths = {edge["from_path"] for edge in packet["edges"]}
            included = {path for path in guard["expected_affected_paths"]
                        if path in excerpt_paths or path in edge_paths}
            self.assertIn("src/guard.ts", included)
            self.assertIn("src/callers.ts", included)
            self.assertIn("src/data.ts", included)
            edge_kinds = {edge["kind"] for edge in packet["edges"]}
            for kind in guard["expected_edge_kinds"]:
                self.assertIn(kind, edge_kinds)
            reasons = omission_reasons(packet)
            for reason in guard["required_omissions"]:
                self.assertIn(reason, reasons)

    def test_graph_coverage_fallback_is_explicit_in_impact_and_packet(self):
        from impact import analyze
        with packet_fixture() as fx:
            empty = {"status": "unavailable", "version": None, "generation": None,
                     "inventory_sha256": None, "edges": [], "omissions": [{"reason": "disabled"}]}
            analysis = analyze(fx["plan"], fx["source"], empty)
            self.assertEqual(analysis["graph_coverage"]["status"], "unavailable")
            self.assertFalse(analysis["graph_coverage"]["qualified"])
            self.assertIn("graph-unavailable", analysis["omissions"])
            partial = copy.deepcopy(fx["graph"])
            partial["status"] = "partial"
            partial["coverage"] = {"status": "partial", "qualified": False,
                                   "contract_version": "9.9.9", "languages": ["typescript"]}
            analysis2 = analyze(fx["plan"], fx["source"], partial)
            self.assertEqual(analysis2["graph_coverage"]["status"], "partial")
            self.assertFalse(analysis2["graph_coverage"]["qualified"])
            self.assertIn("graph-partial", analysis2["omissions"])
            complete = copy.deepcopy(fx["graph"])
            complete["coverage"] = {"status": "complete", "qualified": True,
                                    "contract_version": "9.9.9", "languages": ["typescript"]}
            analysis3 = analyze(fx["plan"], fx["source"], complete)
            self.assertTrue(analysis3["graph_coverage"]["qualified"])

    def test_receipt_hashes_packet(self):
        self.assertEqual(receipt({"generation": "g1"}, b"abc"),
                         {"generation": "g1",
                          "packet_sha256": hashlib.sha256(b"abc").hexdigest()})

    def test_anchor_permutation_is_deterministic(self):
        plan = {"plan_id": "p1", "snapshot_id": "s1", "mode": "STANDARD"}
        graph = {"status": "unavailable", "version": None, "generation": None,
                 "inventory_sha256": None, "edges": [], "omissions": []}
        base = {"path": "src/a.ts", "old_start": 1, "old_count": 1,
                "new_start": 1, "new_count": 1, "removed": ["x"], "added": ["y"]}
        h1 = dict(base, signals=["aaa"])
        h2 = dict(base, signals=["zzz"])
        a1 = {"mode": "STANDARD", "signals": ["aaa", "zzz"], "hunks": [h1, h2], "omissions": []}
        a2 = {"mode": "STANDARD", "signals": ["aaa", "zzz"], "hunks": [h2, h1], "omissions": []}
        self.assertEqual(pack(plan, graph, a1, None, []), pack(plan, graph, a2, None, []))

    def test_invalid_limit_rejected(self):
        plan = {"plan_id": "p1", "snapshot_id": "s1", "mode": "STANDARD"}
        graph = {"status": "unavailable", "version": None, "generation": None,
                 "inventory_sha256": None, "edges": [], "omissions": []}
        analysis = {"mode": "STANDARD", "signals": [], "hunks": [], "omissions": []}
        for bad in (True, 0, 3.5):
            with self.assertRaises(ValueError):
                pack(plan, graph, analysis, None, [], limit=bad)

    def test_analysis_cannot_lower_plan_mode(self):
        plan = {"plan_id": "p1", "snapshot_id": "s1", "mode": "DEEP"}
        graph = {"status": "unavailable", "version": None, "generation": None,
                 "inventory_sha256": None, "edges": [], "omissions": []}
        analysis = {"mode": "FAST", "signals": [], "hunks": [], "omissions": []}
        packet = json.loads(pack(plan, graph, analysis, None, []))
        self.assertEqual(packet["mode"], "DEEP")

    @unittest.skipUnless(os.name == "nt", "Windows junctions only")
    def test_junction_to_secret_is_not_read(self):
        plan = {"plan_id": "p1", "snapshot_id": "s1", "mode": "STANDARD"}
        graph = {"status": "unavailable", "version": None, "generation": None,
                 "inventory_sha256": None, "edges": [], "omissions": []}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = root / "secret"
            secret.mkdir()
            (secret / "config").write_text("JUNCTION_SECRET_MARKER\n", encoding="utf-8")
            src = root / "src"
            src.mkdir()
            try:
                made = subprocess.run(["cmd", "/c", "mklink", "/J",
                                       str(src / "link"), str(secret)],
                                      capture_output=True)
            except OSError:
                self.skipTest("mklink unavailable")
            if made.returncode != 0:
                self.skipTest("mklink unavailable")
            analysis = {"mode": "STANDARD", "signals": [],
                        "hunks": [{"path": "link/config", "old_start": 1, "old_count": 0,
                                   "new_start": 1, "new_count": 1, "removed": [],
                                   "added": ["x"], "signals": []}],
                        "omissions": []}
            raw = pack(plan, graph, analysis, src, ["*"])
            self.assertNotIn(b"JUNCTION_SECRET_MARKER", raw)
            self.assertIn("excerpt-unreadable:link/config",
                          omission_reasons(json.loads(raw)))


if __name__ == "__main__":
    unittest.main()
