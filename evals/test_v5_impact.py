import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills/code-quality-gate/scripts"
REVIEW = SCRIPTS / "review.py"
PROFILE = ROOT / "skills/code-quality-gate/references/examples/profiles/v5-web.json"
sys.path.insert(0, str(SCRIPTS))

import review_workspace
from impact import analyze, signals


@contextmanager
def impact_fixture(files, changes):
    """Build a synthetic repo: commit ``files``, apply ``changes``, plan, materialize.

    ``changes`` maps repo-relative paths to new text, or None to delete.
    Yields ctx with repo, base, plan, and source (the verified workspace).
    """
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
            if content is None:
                target.unlink(missing_ok=True)
            elif isinstance(content, bytes):
                target.write_bytes(content)
            else:
                target.write_text(content, encoding="utf-8", newline="\n")

        git("init", "-q", "--initial-branch=main")
        git("config", "user.name", "Impact fixture")
        git("config", "user.email", "fixture@example.invalid")
        git("config", "commit.gpgsign", "false")
        git("config", "core.autocrlf", "false")
        git("config", "core.hooksPath", str(root / "empty-hooks"))
        for relative, content in files.items():
            write(relative, content)
        git("add", ".")
        git("commit", "-qm", "Baseline")
        base = git("rev-parse", "HEAD").strip()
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
        yield {"repo": repo, "base": base, "run_dir": run_dir, "plan": plan, "source": source}


EMPTY_GRAPH = {"status": "unavailable", "version": None, "generation": None,
               "inventory_sha256": None, "edges": [], "omissions": [{"reason": "disabled"}]}


class SignalTests(unittest.TestCase):
    def test_plan_examples(self):
        self.assertIn("authorization", signals("src/x.ts", ["requirePermission(user)"], []))
        self.assertIn("tenant", signals("ui.tsx", [], ["query.eq('school_id', id)"]))
        self.assertIn("database", signals("x.sql", ["CREATE POLICY school ON reports"], []))
        self.assertEqual(signals("x.py", [], ["print(1)"]), [])

    def test_guard_and_tenant_matching_across_snake_and_camel_case(self):
        self.assertIn("authorization", signals("src/a.py", ["if not require_permission(user):"], []))
        self.assertIn("authorization", signals("src/a.ts", ["checkAuthorization(user, doc)"], []))
        self.assertIn("tenant", signals("src/a.ts", [], ["query.eq('tenantId', tenant.id)"]))
        self.assertIn("tenant", signals("src/a.ts", ["loadStudents(schoolId)"], []))
        self.assertIn("tenant", signals("src/a.ts", [], ["const scope = { organization_id: orgId }"]))

    def test_sql_using_and_with_check_changes(self):
        found = signals("migrations/001.sql",
                        ["USING (school_id = auth.uid())"],
                        ["USING (true)"])
        self.assertIn("database", found)
        self.assertIn("tenant", found)
        self.assertIn("database", signals("migrations/002.sql", [], ["WITH CHECK (tenant_id = auth.uid())"]))

    def test_supabase_service_role_in_edge_function(self):
        found = signals("supabase/functions/report/index.ts", [],
                        ["const admin = createClient(url, SUPABASE_SERVICE_ROLE_KEY)"])
        self.assertIn("database", found)

    def test_react_effect_dependencies(self):
        found = signals("ui.tsx",
                        ["useEffect(() => load(schoolId), [schoolId])"],
                        ["useEffect(() => load(), [])"])
        self.assertIn("frontend", found)
        self.assertIn("tenant", found)

    def test_python_sensitive_import_change(self):
        self.assertIn("execution", signals("x.py", [], ["import subprocess"]))
        self.assertIn("execution", signals("x.py", [], ["import json, subprocess"]))
        self.assertEqual(signals("x.py", [], ["import json"]), [])

    def test_auth_guard_vocabulary_variants(self):
        self.assertIn("authorization", signals("src/a.ts", ["authGuard(user)"], []))
        self.assertIn("authorization", signals("src/a.ts", ["ensureAuthenticated(user)"], []))
        self.assertIn("authorization", signals("src/a.ts", ["const auth = useAuth()"], []))


class AnalyzeTests(unittest.TestCase):
    def test_removed_guard_stays_visible_with_deletion_anchor(self):
        files = {"src/a.ts": "export function load(user) {\n  requirePermission(user)\n  return 1\n}\n"}
        changes = {"src/a.ts": "export function load(user) {\n  return 1\n}\n"}
        with impact_fixture(files, changes) as ctx:
            result = analyze(ctx["plan"], ctx["source"], EMPTY_GRAPH)
        self.assertIn("authorization", result["signals"])
        self.assertEqual(result["mode"], "DEEP")
        self.assertTrue(result["hunks"])
        hunk = result["hunks"][0]
        self.assertEqual(hunk["path"], "src/a.ts")
        self.assertTrue(any("requirePermission(user)" in line for line in hunk["removed"]))
        self.assertEqual(hunk["added"], [])
        self.assertEqual(hunk["old_count"], 1)
        self.assertEqual(hunk["new_count"], 0)
        # Deletion anchor: insertion point in the new file is line 2.
        self.assertEqual(hunk["new_start"], 2)

    def test_mode_never_downgrades_deep_or_architecture(self):
        files = {"src/a.py": "print(1)\n"}
        changes = {"src/a.py": "print(2)\n"}
        with impact_fixture(files, changes) as ctx:
            deep_plan = {**ctx["plan"], "mode": "DEEP"}
            self.assertEqual(analyze(deep_plan, ctx["source"], EMPTY_GRAPH)["mode"], "DEEP")
            arch_plan = {**ctx["plan"], "mode": "ARCHITECTURE"}
            self.assertEqual(analyze(arch_plan, ctx["source"], EMPTY_GRAPH)["mode"], "ARCHITECTURE")
            self.assertEqual(analyze(ctx["plan"], ctx["source"], EMPTY_GRAPH)["signals"], [])

    def test_changed_python_import_raises_but_unchanged_sensitive_import_does_not(self):
        files = {"x.py": "import subprocess\nprint(1)\n"}
        with impact_fixture(files, {"x.py": "import subprocess\nprint(2)\n"}) as ctx:
            unchanged = analyze(ctx["plan"], ctx["source"], EMPTY_GRAPH)
        self.assertEqual(unchanged["signals"], [])
        with impact_fixture(files, {"x.py": "import subprocess\nimport socket\nprint(1)\n"}) as ctx:
            changed = analyze(ctx["plan"], ctx["source"], EMPTY_GRAPH)
        self.assertIn("execution", changed["signals"])
        self.assertEqual(changed["mode"], "DEEP")
        # Inserting a line before the unchanged import must not credit it.
        with impact_fixture(files, {"x.py": "# note\nimport subprocess\nprint(1)\n"}) as ctx:
            inserted = analyze(ctx["plan"], ctx["source"], EMPTY_GRAPH)
        self.assertEqual(inserted["signals"], [])

    def test_unsupported_python_syntax_is_an_explicit_omission(self):
        files = {"x.py": "print(1)\n"}
        changes = {"x.py": "def broken(:\n    pass\n"}
        with impact_fixture(files, changes) as ctx:
            result = analyze(ctx["plan"], ctx["source"], EMPTY_GRAPH)
        self.assertTrue(any("unparsed-python:x.py" in item for item in result["omissions"]))
        self.assertTrue(result["hunks"])

    def test_binary_change_is_an_explicit_unknown(self):
        files = {"data.bin": b"a\0b\n"}
        changes = {"data.bin": b"c\0d\n"}
        with impact_fixture(files, changes) as ctx:
            result = analyze(ctx["plan"], ctx["source"], EMPTY_GRAPH)
        self.assertIn("binary:data.bin", result["omissions"])
        self.assertEqual([h for h in result["hunks"] if h["path"] == "data.bin"], [])

    def test_deleted_file_and_new_file_use_base_and_candidate_sides(self):
        files = {"src/gone.ts": "requirePermission(user)\n", "keep.txt": "k\n"}
        changes = {"src/gone.ts": None,
                   "src/new.ts": "query.eq('tenantId', id)\n"}
        with impact_fixture(files, changes) as ctx:
            result = analyze(ctx["plan"], ctx["source"], EMPTY_GRAPH)
        self.assertIn("authorization", result["signals"])
        self.assertIn("tenant", result["signals"])
        gone = [h for h in result["hunks"] if h["path"] == "src/gone.ts"]
        self.assertTrue(gone)
        self.assertEqual(gone[0]["added"], [])

    def test_graph_edges_attach_to_changed_ranges_only(self):
        files = {"src/a.ts": "requirePermission(user)\nconst x = 1\n"}
        changes = {"src/a.ts": "const x = 1\n"}
        graph = {"status": "complete", "edges": [
            {"kind": "calls", "from_path": "src/endpoint.ts", "from_line": 9,
             "to_path": "src/a.ts", "to_line": 1, "confidence": "certain"},
            {"kind": "calls", "from_path": "src/a.ts", "from_line": 1,
             "to_path": "src/other.ts", "to_line": 3, "confidence": "certain"},
            {"kind": "calls", "from_path": "src/unrelated.ts", "from_line": 1,
             "to_path": "src/other.ts", "to_line": 3, "confidence": "certain"},
        ], "omissions": []}
        with impact_fixture(files, changes) as ctx:
            result = analyze(ctx["plan"], ctx["source"], graph)
            without_graph = analyze(ctx["plan"], ctx["source"], EMPTY_GRAPH)
        self.assertEqual(len(result["affected_edges"]), 2)
        self.assertEqual(len(result["hunks"][0]["edges"]), 2)
        # Graph output attaches evidence; it never changes signals or mode.
        self.assertEqual(result["signals"], without_graph["signals"])
        self.assertEqual(result["mode"], without_graph["mode"])

    def test_unresolvable_base_is_unknown_not_a_new_file(self):
        files = {"x.py": "import subprocess\nprint(1)\n"}
        changes = {"x.py": "import subprocess\nprint(2)\n"}
        with impact_fixture(files, changes) as ctx:
            plan = {**ctx["plan"],
                    "snapshot": {**ctx["plan"]["snapshot"], "base": "0" * 40}}
            result = analyze(plan, ctx["source"], EMPTY_GRAPH)
        self.assertTrue(result["omissions"])
        self.assertTrue(any(item.startswith("base-unavailable:") for item in result["omissions"]))
        self.assertEqual(result["hunks"], [])
        self.assertEqual(result["mode"], "DEEP")

    def test_oversized_bytes_are_an_explicit_unknown(self):
        files = {"big.txt": "start\n"}
        changes = {"big.txt": b"x" * (600 * 1024) + b"\n"}
        with impact_fixture(files, changes) as ctx:
            result = analyze(ctx["plan"], ctx["source"], EMPTY_GRAPH)
        self.assertIn("oversized:big.txt", result["omissions"])

    def test_oversized_change_is_an_explicit_unknown(self):
        files = {"big.py": "x = 1\n"}
        changes = {"big.py": "x = 1\n" + "y = 2\n" * 5000}
        with impact_fixture(files, changes) as ctx:
            result = analyze(ctx["plan"], ctx["source"], EMPTY_GRAPH)
        self.assertIn("oversized:big.py", result["omissions"])
        self.assertEqual([h for h in result["hunks"] if h["path"] == "big.py"], [])


class ProfileTests(unittest.TestCase):
    def test_v5_web_profile_uses_only_supported_fields(self):
        profile = json.loads(PROFILE.read_text(encoding="utf-8"))
        self.assertEqual(profile["version"], 1)
        self.assertLessEqual(set(profile), {"version", "required_checks", "surface_checks",
                                            "high_risk_paths", "surfaces", "require_registry"})
        surfaces = profile["surface_checks"]
        self.assertEqual(surfaces["authorization"], ["authorization-tests", "v5-invariant"])
        self.assertEqual(surfaces["tenant"], ["authorization-tests", "v5-invariant"])
        self.assertIn("database-policy-tests", surfaces["database"])
        known = {"authorization", "tenant", "database", "api", "frontend",
                 "private-data", "secrets", "supply-chain", "ci"}
        self.assertLessEqual(set(surfaces), known)
        # Reserved V5 check names are pinned by routing (D1); only the registered reserved ids may appear.
        checks = set(profile.get("required_checks", []))
        for values in surfaces.values():
            checks.update(values)
        self.assertLessEqual({name for name in checks if name.startswith("v5-")}, {"v5-context", "v5-challenge", "v5-invariant", "v5-graph", "v5-distinct-model"})
        self.assertIs(profile["require_registry"], False)

    def test_v5_web_profile_passes_real_policy_loader(self):
        import hashlib
        import importlib.util

        spec = importlib.util.spec_from_file_location("verify_report", SCRIPTS / "verify-report.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        digest = hashlib.sha256(PROFILE.read_bytes()).hexdigest()
        policy = module.load_policy(PROFILE, digest)
        self.assertEqual(policy["surface_checks"]["authorization"], ["authorization-tests", "v5-invariant"])
        self.assertEqual(policy["surface_checks"]["tenant"], ["authorization-tests", "v5-invariant"])
        self.assertIn("database-policy-tests", policy["surface_checks"]["database"])




class GroundTruthImpactTests(unittest.TestCase):
    def test_multi_language_ground_truth_fixture_records_expected_relationships(self):
        import json
        truth = json.loads((ROOT / "evals/fixtures/v5-impact-truth.json").read_text(encoding="utf-8"))
        self.assertEqual(truth["version"], 1)
        cases = {case["id"]: case for case in truth["cases"]}
        self.assertIn("typescript", {case["language"] for case in truth["cases"]})
        self.assertTrue(any("tsx" in case["language"] for case in truth["cases"]))
        self.assertTrue(any("sql" in case["language"] for case in truth["cases"]))
        guard = cases["ts-removed-authorization-guard"]
        self.assertIn("authorization", guard["expected_signals"])
        self.assertIn("src/callers.ts", guard["expected_affected_paths"])
        self.assertIn("edge-forbidden", guard["required_omissions"])
        for case in truth["cases"]:
            self.assertIn(case["confidence_tier"], ("certain+likely", "omitted-graph"))
            self.assertIn(case["mode_floor"], ("STANDARD", "DEEP", "ARCHITECTURE"))

    def test_sql_ground_truth_case_runs_through_impact_analyze(self):
        with impact_fixture(
            {"supabase/migrations/001_policies.sql": "create table t (id text);\n"},
            {"supabase/migrations/001_policies.sql":
             "create policy p on t using (auth.uid() = owner);\n"}) as ctx:
            result = analyze(ctx["plan"], ctx["source"], EMPTY_GRAPH)
        self.assertIn("database", result["signals"])
        self.assertIn("authorization", result["signals"])
        self.assertEqual(result["mode"], "DEEP")
        self.assertIn("supabase/migrations/001_policies.sql",
                      {hunk["path"] for hunk in result["hunks"]})
        self.assertIn("graph-unavailable", result["omissions"])
        self.assertFalse(result["graph_coverage"]["qualified"])

    def test_tsx_and_python_ground_truth_case_runs_through_impact_analyze(self):
        with impact_fixture(
            {"src/panel.tsx": "export function Panel() { useEffect(load, []); }\n",
             "src/plugin.py": "import json\n"},
            {"src/panel.tsx": "export function Panel() { useEffect(next, [a]); }\n",
             "src/plugin.py": "import importlib\nmod = importlib.import_module(name)\n"}) as ctx:
            result = analyze(ctx["plan"], ctx["source"], EMPTY_GRAPH)
        self.assertIn("frontend", result["signals"])
        self.assertIn("execution", result["signals"])
        self.assertEqual(result["mode"], "DEEP")
        self.assertEqual({hunk["path"] for hunk in result["hunks"]},
                         {"src/panel.tsx", "src/plugin.py"})
        self.assertIn("graph-unavailable", result["omissions"])

    def test_sql_rls_and_dynamic_python_signals_match_ground_truth(self):
        self.assertEqual(set(signals("supabase/migrations/001_policies.sql",
                                     "create policy p on t using (auth.uid() = owner)",
                                     "create policy p on t with check (auth.uid() = owner)")),
                         {"database", "authorization"})
        self.assertEqual(set(signals("src/plugin.py", "import importlib",
                                     "mod = importlib.import_module(name)")),
                         {"execution"})
        self.assertEqual(set(signals("src/panel.tsx", "useEffect(fn)",
                                     "useEffect(next, [a])")),
                         {"frontend"})

if __name__ == "__main__":
    unittest.main()
