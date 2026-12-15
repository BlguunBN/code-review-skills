import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills/code-quality-gate/scripts"
REVIEW = SCRIPTS / "review.py"
sys.path.insert(0, str(SCRIPTS))

import oq_graph
import review_workspace

CONTRACT_PATH = ROOT / "evals/fixtures/oq/contract.json"


@contextmanager
def protocol_fixture(scope="working"):
    with tempfile.TemporaryDirectory(prefix="reviewgate-oq-") as temporary:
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
        git("config", "user.name", "OpenQodex protocol fixture")
        git("config", "user.email", "protocol@example.invalid")
        git("config", "commit.gpgsign", "false")
        git("config", "core.autocrlf", "false")
        git("config", "core.hooksPath", str(root / "empty-hooks"))
        write("src/service.ts", 'export function getSchoolName(id: string) { return String(id); }\n')
        write("src/api.ts", 'import { getSchoolName } from "./service";\n'
                              'export function report(id: string) { return getSchoolName(id); }\n')
        git("add", ".")
        git("commit", "-qm", "Baseline export and caller")
        base = git("rev-parse", "HEAD").strip()

        write("src/service.ts", 'function getSchoolName(id: string) { return String(id); }\n')
        if scope in ("staged", "committed"):
            git("add", "src/service.ts")
        if scope == "committed":
            git("commit", "-qm", "Remove public export")

        run_dir = root / "run"
        args = [sys.executable, str(REVIEW), "plan", "--repo", str(repo), "--run-dir", str(run_dir),
                "--scope", scope]
        if scope == "committed":
            args.extend(["--base", base])
        planned = subprocess.run(args, cwd=repo, text=True, capture_output=True)
        if planned.returncode:
            raise AssertionError(f"production plan failed: {planned.stderr}")
        plan = json.loads((run_dir / "plan.json").read_text(encoding="utf-8"))
        workspace = review_workspace.materialize(repo, plan, run_dir)
        yield {"repo": repo, "run_dir": run_dir, "plan": plan, "source": workspace,
               "workspace": workspace,
               "config": {"executables": {"openqodex": ["oq-test-wrapper", "--local"]}}}


def result(payload, *, error=None):
    return {"exit_code": None if error else 0,
            "stdout": json.dumps(payload).encode("utf-8") if payload is not None else b"",
            "stderr": b"", "seconds": 0.001, "error": error}


def graph_result(kind, generation, items=(), **extra):
    response = {"apiVersion": 1, "kind": kind, "error": None, "target": None,
                "items": list(items), "counts": {"certain": None, "likely": None, "possible": None},
                "leads": [], "unknown": {"floor": False, "reasons": [], "causes": {},
                                           "examples": [], "groups": []},
                "truncated": {"by": None, "omitted": 0, "omittedExact": True, "cursor": None},
                "graph": {"generation": generation, "status": "ok", "reasons": []},
                "listIncomplete": False}
    response.update(extra)
    return response


class ProtocolInvoker:
    def __init__(self, *, generation_candidate="candidate-g1", generation_base="base-g1",
                 capabilities=None, changes=None, failure=None, malformed=None,
                 repeated_cursor=False, mutate_base=False, status_generation=None,
                 overrides=None, mutate_candidate=False, query_generation=None):
        self.calls = []
        self.generation_candidate = generation_candidate
        self.generation_base = generation_base
        self.capabilities = capabilities
        self.changes = changes
        self.failure = failure
        self.malformed = malformed
        self.repeated_cursor = repeated_cursor
        self.mutate_base = mutate_base
        self.status_generation = status_generation
        self.overrides = overrides or {}
        self.mutate_candidate = mutate_candidate
        self.query_generation = query_generation
        self.question_calls = {}

    def __call__(self, argv, cwd, timeout):
        self.calls.append((list(argv), Path(cwd), timeout))
        if "--version" in argv:
            return result(None) | {"stdout": b"0.29.0\n"}
        graph_index = argv.index("graph")
        question = argv[graph_index + 1]
        base_tree = Path(cwd).name.startswith("graph-base-")
        generation = self.generation_base if base_tree else self.generation_candidate
        key = (question, base_tree)
        self.question_calls[key] = self.question_calls.get(key, 0) + 1
        if self.failure == question:
            return result(None, error="timeout")
        if self.malformed == question:
            return {"exit_code": 0, "stdout": b"{broken", "stderr": b"", "seconds": 0.001, "error": None}
        if question == "capabilities":
            capabilities = self.capabilities or {"apiVersion": 1, "modelVersion": 3,
                                                   "operations": ["callers", "tests", "impact", "changes",
                                                                  "status", "capabilities"],
                                                   "languages": ["typescript"]}
            return result(graph_result("capabilities", generation, [capabilities]))
        if question == "build":
            return result(graph_result("status", generation, [{"status": "ok", "generation": generation}]))
        if question == "status":
            if not base_tree and self.status_generation:
                generation = self.status_generation
            return result(graph_result("status", generation, [{"status": "ok", "generation": generation}]))
        if question == "changes":
            if self.mutate_candidate and not base_tree:
                (Path(cwd) / "src/api.ts").write_text("export function changed() {}\n", encoding="utf-8")
            removed = self.changes or [{"type": "removed", "id": "base:src/service.ts#getSchoolName@1:17",
                                         "file": "src/service.ts", "name": "getSchoolName", "kind": "function",
                                         "startLine": 1, "endLine": 1, "snapshot": "base"}]
            payload = graph_result("changes", generation, removed)
            if len(removed) > 20:
                payload["truncated"] = {"by": None, "omitted": len(removed) - 20,
                                         "omittedExact": True, "cursor": None}
            return result(payload)
        if question == "callers":
            override = self.overrides.get((question, base_tree))
            if override is not None:
                return override
            if not base_tree:
                return result(graph_result("callers", generation))
            if self.mutate_base and self.question_calls[key] == 1:
                (Path(cwd) / "src/api.ts").write_text("export function changed() {}\n", encoding="utf-8")
            target = {"id": "src/service.ts#getSchoolName@1:17", "name": "getSchoolName",
                      "kind": "function", "file": "src/service.ts", "line": 1}
            item = {"from": "src/api.ts#report@2:17", "to": target["id"], "kind": "calls", "depth": 1,
                    "site": {"file": "src/api.ts", "line": 2, "tier": "certain", "evidence": "import"},
                    "fromName": "report", "toName": "getSchoolName"}
            payload = graph_result("callers", self.query_generation or generation, [item], target=target)
            if self.repeated_cursor:
                payload["truncated"] = {"by": None, "omitted": 1,
                                         "omittedExact": True, "cursor": "repeat-me"}
            return result(payload)
        if question == "tests":
            override = self.overrides.get((question, base_tree))
            if override is not None:
                return override
            return result(graph_result("tests", generation))
        if question == "impact":
            override = self.overrides.get((question, base_tree))
            if override is not None:
                return override
            return result(graph_result("impact", generation))
        raise AssertionError(f"unexpected graph command: {argv}")


def enabled_test_contract():
    contract = copy.deepcopy(oq_graph.CONTRACTS["0.29.0"])
    contract["enabled"] = True
    contract["disabled_reason"] = None
    contract["apiVersion"] = 1
    contract["modelVersion"] = 3
    contract["operations"] = ["callers", "tests", "impact", "changes", "status", "capabilities"]
    return contract


class GenerationTests(unittest.TestCase):
    def test_validate_generation_rejects_empty_and_mismatch(self):
        with self.assertRaises(ValueError):
            oq_graph.validate_generation("g1", "g2")
        with self.assertRaises(ValueError):
            oq_graph.validate_generation("", "")
        self.assertIsNone(oq_graph.validate_generation("g1", "g1"))

    def test_observed_windows_contract_is_disabled_without_stable_generation(self):
        contract = oq_graph.CONTRACTS["0.29.0"]
        captured = json.loads(CONTRACT_PATH.read_text(encoding="utf-8-sig"))["versions"]["0.29.0"]
        self.assertFalse(contract["enabled"])
        self.assertFalse(captured["enabled"])
        self.assertIsNone(captured["observed_generation"])
        self.assertIn("generation", contract["disabled_reason"].lower())
        self.assertIn("graph.generation", captured["generation_fields"])
        self.assertEqual(captured["commands"]["version"]["stdout"], "0.29.0\n")

    def test_removed_export_base_caller_is_bound_in_all_review_scopes(self):
        for scope in ("working", "staged", "committed"):
            with self.subTest(scope=scope), protocol_fixture(scope) as ctx:
                invoker = ProtocolInvoker()
                with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                    collected = oq_graph.collect(ctx, invoker)
                self.assertEqual(collected["status"], "complete")
                self.assertEqual(collected["version"], "0.29.0")
                self.assertEqual(collected["generation"], "candidate-g1")
                self.assertEqual(len(collected["inventory_sha256"]), 64)
                self.assertEqual(collected["omissions"], [])
                self.assertIn({"kind": "calls", "from_path": "src/api.ts", "from_line": 2,
                               "to_path": "src/service.ts", "to_line": 1, "confidence": "certain"},
                              collected["edges"])
                base_queries = [(argv, cwd) for argv, cwd, _timeout in invoker.calls
                                if "graph" in argv and argv[argv.index("graph") + 1]
                                in {"callers", "tests", "impact"} and cwd.name.startswith("graph-base-")]
                self.assertTrue(base_queries)
                self.assertTrue(all("--generation" in argv and
                                    argv[argv.index("--generation") + 1] == "base-g1"
                                    for argv, _cwd in base_queries))
                self.assertTrue(any("--depth" in argv and argv[argv.index("--depth") + 1] == "1"
                                    for argv, _cwd in base_queries))
                self.assertTrue(any("--limit" in argv and argv[argv.index("--limit") + 1] == "20"
                                    for argv, _cwd in base_queries))

    def test_missing_binary_returns_unavailable_without_graph_queries(self):
        ctx = {"config": {"executables": {"openqodex": ["missing-openqodex"]}}}
        missing = lambda argv, cwd, timeout: result(None, error="missing")
        collected = oq_graph.collect(ctx, missing)
        self.assertEqual(collected["status"], "unavailable")
        self.assertEqual(collected["edges"], [])

    def test_timeout_and_malformed_query_become_explicit_partial_omissions(self):
        for options, expected in (({"failure": "callers"}, "timeout"),
                                  ({"malformed": "callers"}, "malformed JSON")):
            with self.subTest(expected=expected), protocol_fixture("working") as ctx:
                invoker = ProtocolInvoker(**options)
                with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                    collected = oq_graph.collect(ctx, invoker)
                self.assertEqual(collected["status"], "partial")
                self.assertEqual(collected["edges"], [])
                self.assertTrue(any(expected in omission["reason"] for omission in collected["omissions"]))

    def test_unsupported_capabilities_fail_closed(self):
        with protocol_fixture("working") as ctx:
            invoker = ProtocolInvoker(capabilities={"apiVersion": 1, "modelVersion": 3,
                                                     "operations": ["status", "capabilities"]})
            with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                collected = oq_graph.collect(ctx, invoker)
            self.assertEqual(collected["status"], "unavailable")
            self.assertEqual(collected["edges"], [])
            self.assertIn("unsupported", collected["omissions"][-1]["reason"])
            self.assertFalse(any("changes" in argv for argv, _cwd, _timeout in invoker.calls))

    def test_repeated_cursor_is_reported_and_query_stops(self):
        with protocol_fixture("working") as ctx:
            invoker = ProtocolInvoker(repeated_cursor=True)
            with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                collected = oq_graph.collect(ctx, invoker)
            self.assertEqual(collected["status"], "partial")
            self.assertTrue(any("repeated graph cursor" in omission["reason"]
                                for omission in collected["omissions"]))
            base_callers = [(argv, cwd) for argv, cwd, _timeout in invoker.calls
                            if "graph" in argv and argv[argv.index("graph") + 1] == "callers"
                            and cwd.name.startswith("graph-base-")]
            self.assertEqual(len(base_callers), 2)
            self.assertIn("--cursor", base_callers[1][0])

    def test_changed_graph_inventory_discards_all_edges(self):
        for options in ({"mutate_base": True}, {"mutate_candidate": True}):
            with self.subTest(options=options), protocol_fixture("working") as ctx:
                invoker = ProtocolInvoker(**options)
                with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                    collected = oq_graph.collect(ctx, invoker)
                self.assertEqual(collected["status"], "unavailable")
                self.assertEqual(collected["edges"], [])
                self.assertTrue(any("inventory changed" in omission["reason"]
                                    for omission in collected["omissions"]))

    def test_generation_mismatch_discards_all_edges(self):
        with protocol_fixture("working") as ctx:
            invoker = ProtocolInvoker(status_generation="candidate-g2")
            with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                collected = oq_graph.collect(ctx, invoker)
            self.assertEqual(collected["status"], "unavailable")
            self.assertEqual(collected["edges"], [])
            self.assertIn("generation changed", collected["omissions"][-1]["reason"])

    def test_query_generation_mismatch_discards_all_edges(self):
        with protocol_fixture("working") as ctx:
            invoker = ProtocolInvoker(query_generation="base-g2")
            with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                collected = oq_graph.collect(ctx, invoker)
            self.assertEqual(collected["status"], "unavailable")
            self.assertEqual(collected["edges"], [])
            self.assertIn("generation changed", collected["omissions"][-1]["reason"])

    def test_changed_symbol_and_result_limits_are_enforced(self):
        changes = [{"type": "added", "file": "src/service.ts", "name": f"name{i}", "startLine": 1}
                   for i in range(25)]
        with protocol_fixture("working") as ctx:
            invoker = ProtocolInvoker(changes=changes)
            with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                collected = oq_graph.collect(ctx, invoker)
            query_calls = [(argv, cwd) for argv, cwd, _timeout in invoker.calls
                           if "graph" in argv and argv[argv.index("graph") + 1] in {"callers", "tests", "impact"}]
            self.assertEqual(len(query_calls), 36)
            self.assertTrue(any("changed-symbol limit 12" in item["reason"] for item in collected["omissions"]))
            for argv, _cwd in query_calls:
                self.assertIn("--limit", argv)
                self.assertLessEqual(int(argv[argv.index("--limit") + 1]), 20)
                if argv[argv.index("graph") + 1] == "callers":
                    self.assertEqual(argv[argv.index("--depth") + 1], "1")

    def test_page_result_limit_does_not_accept_items_beyond_twenty(self):
        caller = {"id": "src/service.ts#getSchoolName@1:17", "name": "getSchoolName",
                  "kind": "function", "file": "src/service.ts", "line": 1}
        invalid = {"from": "missing.ts#outside@1:1", "to": caller["id"], "kind": "calls",
                   "site": {"file": "missing.ts", "line": 1, "tier": "certain"}}
        valid = {"from": "src/api.ts#report@2:17", "to": caller["id"], "kind": "calls",
                 "site": {"file": "src/api.ts", "line": 2, "tier": "certain"}}
        page = graph_result("callers", "base-g1", [invalid] * 20 + [valid] * 5, target=caller)
        page["truncated"] = {"by": None, "omitted": 5, "omittedExact": True, "cursor": None}
        with protocol_fixture("working") as ctx:
            invoker = ProtocolInvoker(overrides={("callers", True): result(page)})
            with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                collected = oq_graph.collect(ctx, invoker)
            self.assertEqual(collected["edges"], [])
            self.assertTrue(any("omitted 5 results" in item["reason"] for item in collected["omissions"]))

    def test_total_collection_budget_is_hard(self):
        ctx = {"config": {}}
        calls = []
        def invoke(argv, cwd, timeout):
            calls.append((argv, timeout))
            return result(None) | {"stdout": b"0.29.0\n"}
        with patch.object(oq_graph, "MAX_TOTAL_SECONDS", 0):
            collected = oq_graph.collect(ctx, invoke)
        self.assertEqual(collected["status"], "unavailable")
        self.assertEqual(calls, [])

    def test_disabled_contract_returns_unavailable_without_graph_queries(self):
        with protocol_fixture("working") as ctx:
            invoker = ProtocolInvoker()
            collected = oq_graph.collect(ctx, invoker)
            self.assertEqual(collected["status"], "unavailable")
            self.assertEqual(collected["edges"], [])
            self.assertFalse(any("graph" in argv for argv, _cwd, _t in invoker.calls))

    def test_depth_beyond_one_caller_edge_is_dropped(self):
        target = {"id": "src/service.ts#getSchoolName@1:17", "name": "getSchoolName",
                  "kind": "function", "file": "src/service.ts", "line": 1}
        item = {"from": "src/api.ts#report@2:17", "to": target["id"], "kind": "calls", "depth": 2,
                "site": {"file": "src/api.ts", "line": 2, "tier": "certain"}}
        page = graph_result("callers", "base-g1", [item], target=target)
        with protocol_fixture("working") as ctx:
            invoker = ProtocolInvoker(overrides={("callers", True): result(page)})
            with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                collected = oq_graph.collect(ctx, invoker)
            self.assertEqual(collected["status"], "partial")
            self.assertEqual(collected["edges"], [])
            self.assertTrue(any("depth exceeds 1" in o["reason"] for o in collected["omissions"]))

    def test_candidate_caller_edge_is_collected_from_candidate_tree(self):
        target = {"id": "src/service.ts#getSchoolName@1:17", "name": "getSchoolName",
                  "kind": "function", "file": "src/service.ts", "line": 1}
        item = {"from": "src/api.ts#report@2:17", "to": target["id"], "kind": "calls", "depth": 1,
                "site": {"file": "src/api.ts", "line": 2, "tier": "certain"}}
        page = graph_result("callers", "candidate-g1", [item], target=target)
        changes = [{"type": "added", "file": "src/service.ts", "name": "getSchoolName",
                    "kind": "function", "startLine": 1}]
        with protocol_fixture("working") as ctx:
            invoker = ProtocolInvoker(changes=changes, overrides={("callers", False): result(page)})
            with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                collected = oq_graph.collect(ctx, invoker)
            self.assertEqual(collected["status"], "complete")
            self.assertIn({"kind": "calls", "from_path": "src/api.ts", "from_line": 2,
                           "to_path": "src/service.ts", "to_line": 1, "confidence": "certain"},
                          collected["edges"])

    def test_malformed_cursor_and_truncation_metadata_become_omissions(self):
        target = {"id": "src/service.ts#getSchoolName@1:17", "name": "getSchoolName",
                  "kind": "function", "file": "src/service.ts", "line": 1}
        item = {"from": "src/api.ts#report@2:17", "to": target["id"], "kind": "calls", "depth": 1,
                "site": {"file": "src/api.ts", "line": 2, "tier": "certain"}}
        for mutated, expected in (
                ({"cursor": {"bad": 1}}, "invalid graph cursor"),
                ({}, "invalid truncation metadata")):
            with self.subTest(expected=expected), protocol_fixture("working") as ctx:
                page = graph_result("callers", "base-g1", [item], target=target)
                if expected == "invalid truncation metadata":
                    del page["truncated"]
                else:
                    page["truncated"] = {"by": None, "omitted": 0, "omittedExact": True, **mutated}
                invoker = ProtocolInvoker(overrides={("callers", True): result(page)})
                with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                    collected = oq_graph.collect(ctx, invoker)
                self.assertEqual(collected["status"], "partial")
                self.assertTrue(any(expected in o["reason"] for o in collected["omissions"]))

    def test_malformed_changed_symbols_are_counted_not_crashing(self):
        changes = [{"type": "removed", "file": "src/service.ts", "startLine": [1]},
                   "junk",
                   {"type": "removed", "file": "src/service.ts", "name": "getSchoolName", "startLine": 1}]
        with protocol_fixture("working") as ctx:
            invoker = ProtocolInvoker(changes=changes)
            with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                collected = oq_graph.collect(ctx, invoker)
            self.assertEqual(collected["status"], "partial")
            self.assertTrue(any("2 malformed changed-symbol" in o["reason"] for o in collected["omissions"]))

    def test_excess_hops_are_capped_with_omission(self):
        hop = {"from": "src/api.ts#report@2:17", "to": "src/service.ts#getSchoolName@1:17",
               "kind": "calls", "depth": 1,
               "site": {"file": "src/api.ts", "line": 2, "tier": "certain"}}
        page = graph_result("impact", "base-g1", [{"hops": [dict(hop) for _ in range(25)]}])
        with protocol_fixture("working") as ctx:
            invoker = ProtocolInvoker(overrides={("impact", True): result(page)})
            with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                collected = oq_graph.collect(ctx, invoker)
            self.assertTrue(any("hop limit" in o["reason"] for o in collected["omissions"]))

    def test_metadata_endpoint_and_site_mismatch_and_tier_downgrade_are_dropped(self):
        target = {"id": "src/service.ts#getSchoolName@1:17", "name": "getSchoolName",
                  "kind": "function", "file": "src/service.ts", "line": 1}
        cases = [
            {"from": ".git/config#x@1:1", "to": target["id"], "kind": "calls", "depth": 1,
             "site": {"file": ".git/config", "line": 1, "tier": "certain"}},
            {"from": "src/api.ts#report@2:17", "to": target["id"], "kind": "calls", "depth": 1,
             "site": {"file": "src/other.ts", "line": 2, "tier": "certain"}},
            {"from": "src/api.ts#report@2:17", "to": target["id"], "kind": "calls", "depth": 1,
             "confidence": "certain",
             "site": {"file": "src/api.ts", "line": 2, "tier": "possible"}},
        ]
        for item in cases:
            with self.subTest(item=item), protocol_fixture("working") as ctx:
                page = graph_result("callers", "base-g1", [item], target=target)
                invoker = ProtocolInvoker(overrides={("callers", True): result(page)})
                with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                    collected = oq_graph.collect(ctx, invoker)
                self.assertEqual(collected["edges"], [])
                self.assertEqual(collected["status"], "partial")

    def test_bounded_invoke_caps_output_and_terminates_on_timeout(self):
        large = oq_graph.bounded_invoke(
            [sys.executable, "-c", "import sys;sys.stdout.buffer.write(b'x'*(2*1024*1024))"], ROOT, 5.0)
        self.assertEqual(large["error"], "output_limit")
        self.assertLessEqual(len(large["stdout"]) + len(large["stderr"]), oq_graph.MAX_RESPONSE_BYTES)
        timeout = oq_graph.bounded_invoke([sys.executable, "-c", "import time;time.sleep(5)"], ROOT, 0.1)
        self.assertEqual(timeout["error"], "timeout")


class CoverageTests(unittest.TestCase):
    def test_disabled_partial_and_complete_coverage_states(self):
        with protocol_fixture("working") as ctx:
            collected = oq_graph.collect(ctx, ProtocolInvoker())
            self.assertEqual(collected["coverage"]["status"], "unavailable")
            self.assertFalse(collected["coverage"]["qualified"])
            with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                failed = oq_graph.collect(ctx, ProtocolInvoker(failure="callers"))
            self.assertEqual(failed["coverage"]["status"], "partial")
            self.assertFalse(failed["coverage"]["qualified"])
            with patch.dict(oq_graph.CONTRACTS, {"0.29.0": enabled_test_contract()}):
                complete = oq_graph.collect(ctx, ProtocolInvoker())
            self.assertEqual(complete["coverage"]["status"], "complete")
            self.assertTrue(complete["coverage"]["qualified"])
            self.assertIn("typescript", complete["coverage"]["languages"])

if __name__ == "__main__":
    unittest.main()
