import json
from collections import Counter
from pathlib import Path
import tempfile
import unittest

from prepare_git_cases import git, prepare_cases


def case(*paths, case_id="c1"):
    return {"id": case_id, "files": [{"path": path, "before": "x\n"} for path in paths]}


class CorpusTests(unittest.TestCase):
    def test_rejects_invalid_cases_before_writing_any_output(self):
        invalid_cases = [
            [case("../outside")],
            [case(".GiT/config")],
            [case("Src/a.py", "src/A.py")],
            [case("Src/a.py", "src/b.py")],
            [case("src", "src/a.py")],
            [case("/absolute")],
            [case("C:/absolute")],
            [case("src/NUL.txt")],
            [case("src/NUL .txt")],
            [case(".git /config")],
            [case("GIT~1/config")],
            [case("one"), case("two")],
            [case("src/a.py", case_id="nul")],
            [{"id": "c1", "files": [{"path": "x", "before": None, "after": None}]}],
            [{"id": "c1", "files": [{"path": "x", "before": b"bytes"}]}],
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for cases in invalid_cases:
                with self.subTest(cases=cases):
                    output = root / "parent/run"
                    with self.assertRaises(ValueError):
                        prepare_cases(output, [case("valid.txt", case_id="c0"), *cases])
                    self.assertEqual(list(root.iterdir()), [])

    def test_preserves_existing_output(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "run"
            output.mkdir()
            sentinel = output / "sentinel"
            sentinel.write_text("keep", encoding="utf-8")
            with self.assertRaises(ValueError):
                prepare_cases(output, [case("file.txt")])
            self.assertEqual(list(output.iterdir()), [sentinel])
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")

    def test_deterministic_patch_and_neutral_history(self):
        fixture = case("CONTRACT.md")
        fixture.update(
            family="private-family",
            split="private-split",
            truth={"root": "private-reason", "severity": "critical"},
            witness={"kind": "draft", "reviewer": "private-reviewer"},
        )
        fixture["files"] += [
            {"path": "new.txt", "before": None, "after": "move\n"},
            {"path": "edit.txt", "before": "before\n", "after": "after\n"},
            {"path": "old.txt", "before": "move\n", "after": None},
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second = (prepare_cases(root / name, [fixture]) for name in ("one", "two"))
            self.assertEqual(first, second)
            self.assertEqual(set(first["c1"]), {"base", "patch_sha256", "paths"})
            self.assertEqual(first["c1"]["paths"], ["edit.txt", "new.txt", "old.txt"])
            folder = root / "one/c1"
            patch = (folder / "change.diff").read_bytes()
            self.assertEqual(patch, (root / "two/c1/change.diff").read_bytes())
            self.assertIn(b"new file mode", patch)
            self.assertIn(b"deleted file mode", patch)
            repo = folder / "workshop"
            self.assertEqual(
                git(repo, "ls-tree", "--name-only", "HEAD").decode().splitlines(),
                ["CONTRACT.md", "edit.txt", "old.txt"],
            )
            history = git(repo, "log", "--format=fuller", "--patch")
            for private in (b"private-family", b"private-split", b"private-reason", b"critical",
                            b"draft", b"private-reviewer"):
                self.assertNotIn(private, history + patch + (root / "one/manifest.json").read_bytes())
            self.assertEqual((repo / "new.txt").read_bytes(), b"move\n")
            self.assertEqual((repo / "edit.txt").read_bytes(), b"after\n")
            self.assertFalse((repo / "old.txt").exists())

    def test_pilot_catalog_has_four_complete_families(self):
        path = Path(__file__).resolve().parent / "fixtures/v5-dev.json"
        cases = json.loads(path.read_text(encoding="utf-8"))
        counts = Counter(fixture["family"] for fixture in cases)
        self.assertEqual(counts, {"f01": 5, "f02": 5, "f03": 5, "f05": 5})
        self.assertEqual({fixture["split"] for fixture in cases}, {"pilot"})
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "pilot"
            manifest = prepare_cases(output, cases)
            for fixture in cases:
                with self.subTest(case_id=fixture["id"]):
                    self.assertEqual(fixture["witness"], {"kind": "draft"})
                    self.assertNotIn("truth", fixture)
                    repo = output / fixture["id"] / "workshop"
                    self.assertTrue((repo / "CONTRACT.md").is_file())
                    paths = manifest[fixture["id"]]["paths"]
                    self.assertTrue(paths)


if __name__ == "__main__":
    unittest.main()
