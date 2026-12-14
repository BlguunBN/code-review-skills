import json
import os
from pathlib import Path
import stat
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

import review_workspace
import scanners


@contextmanager
def graph_fixture(*, scope="working", staged=None, live=None, after_plan=None, prepare=None,
                  materialize_with=None):
    """Build a small local Git repo and materialize a production review plan."""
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
        git("config", "user.name", "Graph fixture")
        git("config", "user.email", "fixture@example.invalid")
        git("config", "commit.gpgsign", "false")
        git("config", "core.autocrlf", "false")
        git("config", "core.hooksPath", str(root / "empty-hooks"))
        write("src/a.ts", "export const a=0\n")
        write(".gitignore", "ignored/\n")
        git("add", ".")
        git("commit", "-qm", "Baseline")
        base = git("rev-parse", "HEAD").strip()
        if prepare:
            prepare(repo, root, git, write, base)
        if staged is not None:
            write("src/a.ts", staged)
            git("add", "src/a.ts")
        if live is not None:
            write("src/a.ts", live)

        run_dir = root / "run"
        command = [sys.executable, str(REVIEW), "plan", "--repo", str(repo), "--run-dir", str(run_dir),
                   "--scope", scope]
        if scope == "committed":
            command.extend(["--base", base])
        planned = subprocess.run(command, cwd=repo, text=True, capture_output=True)
        if planned.returncode != 0:
            raise AssertionError(f"production plan failed: {planned.stderr}")
        plan = json.loads((run_dir / "plan.json").read_text(encoding="utf-8"))
        if after_plan:
            after_plan(repo, root, git, write, base, plan)
        workspace = (materialize_with or review_workspace.materialize)(repo, plan, run_dir)
        yield {"repo": repo, "base": base, "run_dir": run_dir, "plan": plan, "source": workspace,
               "workspace": workspace}


class GraphCopyTests(unittest.TestCase):
    def test_staged_blob_is_transferred_and_live_overlay_is_not_used(self):
        def materialize_with_missing_staged_object(repo, plan, run_dir):
            staged_oid = subprocess.check_output(
                ["git", "-C", str(repo), "rev-parse", ":src/a.ts"], text=True).strip()
            original_run = subprocess.run

            def drop_object_after_clone(command, *args, **kwargs):
                result = original_run(command, *args, **kwargs)
                if command[0] == "git" and command[1] == "clone":
                    clone = Path(command[-1])
                    object_dir = Path(review_workspace.git_bytes(clone, "rev-parse", "--git-path", "objects")
                                      .decode().strip())
                    if not object_dir.is_absolute():
                        object_dir = clone / object_dir
                    loose_object = object_dir / staged_oid[:2] / staged_oid[2:]
                    self.assertTrue(loose_object.is_file(), "fixture staged blob was not copied as a loose object")
                    loose_object.unlink()
                    self.assertNotEqual(review_workspace.git_rc(
                        clone, "cat-file", "-e", f"{staged_oid}^{{blob}}"), 0)
                return result

            with patch.object(review_workspace.subprocess, "run", side_effect=drop_object_after_clone):
                return review_workspace.materialize(repo, plan, run_dir)

        with graph_fixture(scope="staged", staged="export const a=1\n", live="export const a=2\n",
                           materialize_with=materialize_with_missing_staged_object) as ctx:
            staged_oid = subprocess.check_output(
                ["git", "-C", str(ctx["repo"]), "rev-parse", ":src/a.ts"], text=True).strip()
            self.assertEqual(review_workspace.git_rc(ctx["source"], "cat-file", "-e", f"{staged_oid}^{{blob}}"), 0)
            copied = scanners.graph_copy(ctx)
            self.assertEqual((copied / "src/a.ts").read_text(encoding="utf-8"), "export const a=1\n")
            self.assertIn(b"a=1", review_workspace.git_bytes(copied, "show", ":src/a.ts"))
            self.assertNotIn(b"a=2", review_workspace.git_bytes(copied, "show", ":src/a.ts"))

    def test_committed_candidate_remains_pinned_after_head_advances(self):
        def advance(_repo, _root, git, write, _base, _plan):
            write("src/a.ts", "export const a=2\n")
            git("commit", "-qam", "Advance HEAD after planning")

        with graph_fixture(scope="committed", after_plan=advance) as ctx:
            copied = scanners.graph_copy(ctx)
            self.assertEqual((copied / "src/a.ts").read_text(encoding="utf-8"), "export const a=0\n")
            self.assertEqual(review_workspace.object_id(copied, "HEAD"), ctx["plan"]["snapshot"]["head"])

    def test_working_copy_preserves_untracked_and_deleted_paths(self):
        def change_working(repo, _root, _git, _write, _base):
            (repo / "src/a.ts").unlink()
            target = repo / "src/new.ts"
            target.write_text("export const fresh=1\n", encoding="utf-8", newline="\n")

        with graph_fixture(prepare=change_working) as ctx:
            copied = scanners.graph_copy(ctx)
            self.assertFalse((copied / "src/a.ts").exists())
            self.assertEqual((copied / "src/new.ts").read_text(encoding="utf-8"), "export const fresh=1\n")

    def test_candidate_supplied_root_openqodex_is_rejected(self):
        def supply_metadata(repo, _root, _git, _write, _base):
            target = repo / ".openqodex" / "candidate.json"
            target.parent.mkdir()
            target.write_text("{}\n", encoding="utf-8")

        with graph_fixture(prepare=supply_metadata) as ctx:
            with self.assertRaisesRegex(ValueError, r"\.openqodex"):
                scanners.graph_copy(ctx)

    def test_tracked_root_openqodex_is_rejected(self):
        def track_metadata(repo, _root, git, write, _base):
            write(".openqodex/candidate.json", "{}\n")
            git("add", ".openqodex/candidate.json")
            git("commit", "-qm", "Track candidate OpenQodex metadata")

        with graph_fixture(prepare=track_metadata) as ctx:
            with self.assertRaisesRegex(ValueError, r"\.openqodex"):
                scanners.graph_copy(ctx)

    def test_escaping_symlink_is_rejected(self):
        def supply_link(repo, root, _git, _write, _base):
            outside = root / "outside.txt"
            outside.write_text("do not disclose\n", encoding="utf-8")
            try:
                os.symlink(outside, repo / "src/escape.ts")
            except (OSError, NotImplementedError) as error:
                raise unittest.SkipTest(f"symlink fixture unavailable: {error}")

        with graph_fixture(prepare=supply_link) as ctx:
            with self.assertRaisesRegex(ValueError, r"symlink|reparse|unsupported"):
                scanners.graph_copy(ctx)

    def test_inventory_includes_and_detects_modified_ignored_content(self):
        with graph_fixture() as ctx:
            ignored = ctx["source"] / "ignored/cache.bin"
            ignored.parent.mkdir()
            ignored.write_bytes(b"first")
            before = review_workspace.inventory(ctx["source"])
            self.assertIn("ignored/cache.bin", before)
            ignored.write_bytes(b"second")
            after = review_workspace.inventory(ctx["source"])
            self.assertNotEqual(before, after)
            with self.assertRaisesRegex(ValueError, "ignored"):
                scanners.graph_copy(ctx)

    def test_inventory_binds_file_modes(self):
        with graph_fixture() as ctx:
            target = ctx["source"] / "src/a.ts"
            before = review_workspace.inventory(ctx["source"])
            os.chmod(target, 0o444 if os.name == "nt" else 0o755)
            after = review_workspace.inventory(ctx["source"])
            self.assertNotEqual(before, after)
            self.assertIn("file:", after["src/a.ts"])
            os.chmod(target, 0o666 if os.name == "nt" else 0o644)
            self.assertTrue(stat.S_ISREG(target.stat().st_mode))

    def test_copy_is_unique_and_cleanup_removes_only_its_job(self):
        with graph_fixture() as ctx:
            jobs = ctx["run_dir"] / "jobs"
            jobs.mkdir()
            sentinel = jobs / "other-job"
            sentinel.mkdir()
            (sentinel / "keep.txt").write_text("keep\n", encoding="utf-8")
            first = scanners.graph_copy(ctx)
            second = scanners.graph_copy(ctx)
            self.assertNotEqual(first, second)
            scanners.discard_copy(ctx, first)
            self.assertFalse(first.exists())
            self.assertTrue((sentinel / "keep.txt").is_file())
            self.assertTrue(second.is_dir())
            scanners.discard_copy(ctx, second)

    def test_graph_inventory_detects_source_edits_but_allows_generated_root_cache(self):
        with graph_fixture() as ctx:
            copied = scanners.graph_copy(ctx)
            self.assertIsNone(scanners.verify_graph_copy(ctx, copied))
            generated = copied / ".openqodex/cache.db"
            generated.parent.mkdir()
            generated.write_bytes(b"generated graph cache")
            self.assertIsNone(scanners.verify_graph_copy(ctx, copied))
            (copied / "src/a.ts").write_text("changed by graph tool\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "modified the verified source inventory"):
                scanners.verify_graph_copy(ctx, copied)
            scanners.discard_copy(ctx, copied)


if __name__ == "__main__":
    unittest.main()
