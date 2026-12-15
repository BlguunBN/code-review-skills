from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from prepare_git_cases import git
from v5_corpus import compile_set, partition


FIXTURES = Path(__file__).resolve().parent / "fixtures"
CONTRACT = "A report contains the expected heading and unit.\nAmounts use the same unit.\n"


def family(slot, split, *, offset=0):
    cases = []
    for index in range(5):
        truth = {
            "root": f"private-root-{index}",
            "category": "business",
            "severity": "high",
            "path": "report.txt",
            "line": 2,
            "cross_file": False,
        } if index < 4 else None
        cases.append({
            "id": hashlib.sha256(f"{slot}/{index}".encode()).hexdigest()[:16],
            "family": slot,
            "split": split,
            "files": [
                {"path": "CONTRACT.md", "before": CONTRACT},
                {
                    "path": "report.txt",
                    "before": f"Header\nold-{index + offset}\nFooter\n",
                    "after": f"Header\nnew-{index + offset}\nFooter\n",
                },
            ],
            "truth": truth,
            "witness": {
                "kind": "static",
                "contract": CONTRACT,
                "reviewer": "private-reviewer",
                "path": "report.txt",
                "line": 2,
            },
        })
    return cases


class FamiliesTests(unittest.TestCase):
    def test_partitions_are_disjoint_and_catalog_keeps_sealed_slots_opaque(self):
        parts = partition({f"f{i:02}": "dev" if i < 30 else "sealed" for i in range(40)})
        self.assertEqual([len(parts[key]) for key in ("dev", "sealed")], [30, 10])
        self.assertFalse(set(parts["dev"]) & set(parts["sealed"]))
        with self.assertRaises(ValueError):
            partition(json.loads('{"f01":["dev","sealed"]}'))

        catalog = json.loads((FIXTURES / "v5-families.json").read_text(encoding="utf-8"))
        parts = partition(catalog["families"])
        expected_dev = sorted(family for family, split in catalog["families"].items() if split == "dev")
        expected_sealed = sorted(family for family, split in catalog["families"].items() if split == "sealed")
        self.assertEqual(parts["dev"], expected_dev)
        self.assertEqual(parts["sealed"], expected_sealed)
        self.assertEqual([len(parts[key]) for key in ("dev", "sealed")], [30, 30])
        self.assertEqual(set(parts["dev"]) | set(parts["sealed"]), set(catalog["families"]))
        self.assertEqual(catalog["pilot"], ["f01", "f02", "f03", "f05"])
        self.assertEqual(catalog["controls"], {"dev": 30, "sealed": 30})
        self.assertEqual(catalog["defects"]["sealed"], {
            "authorization": 24, "rls": 18, "cross-file": 18, "async": 15,
            "business": 15, "frontend": 12, "api": 12, "dependency": 6,
        })
        combined = Counter(catalog["defects"]["dev"]) + Counter(catalog["defects"]["sealed"])
        self.assertEqual(dict(combined), {
            "authorization": 46, "rls": 37, "cross-file": 37, "async": 30,
            "business": 30, "frontend": 23, "api": 23, "dependency": 14,
        })

    def test_rejects_partition_and_patch_overlap_before_writing(self):
        dev = family("f01", "dev")
        sealed = family("f04", "sealed", offset=10)
        duplicate = deepcopy(sealed)
        for case in duplicate:
            case["family"] = "f01"
        other_context = deepcopy(sealed)
        other_context[0]["files"][1].update(before="New header\nold-0\n", after="New header\nnew-0\n")
        misplaced = family("f04", "dev")
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "run"
            for cases in (dev + duplicate, dev + other_context, misplaced):
                with self.subTest(count=len(cases)), self.assertRaises(ValueError):
                    compile_set(cases, output, "dev")
                self.assertFalse(output.exists())

    def test_normalized_patches_ignore_line_ending_only_edits(self):
        dev = family("f01", "dev")
        sealed = family("f04", "sealed", offset=10)
        sealed[0]["files"][1] = deepcopy(dev[0]["files"][1])
        sealed[0]["files"].append({"path": "notes.txt", "before": "Notes\n", "after": "Notes\r\n"})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, "duplicate normalized patch"):
                compile_set(dev + sealed, root / "sealed", "sealed")
            self.assertFalse((root / "sealed").exists())
            dev[0]["files"][1]["after"] = dev[0]["files"][1]["before"].replace("\n", "\r\n")
            with self.assertRaisesRegex(ValueError, "normalized changes"):
                compile_set(dev, root / "dev", "dev")
            self.assertFalse((root / "dev").exists())

    def test_rejects_partial_or_stale_static_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            for index, claim in enumerate((CONTRACT[0], CONTRACT.splitlines()[0], CONTRACT)):
                output = Path(directory) / str(index)
                cases = family("f01", "dev")
                for case in cases:
                    case["files"][0]["before"] += "The report shows the date.\n"
                    case["witness"]["contract"] = case["files"][0]["before"]
                cases[0]["witness"]["contract"] = claim
                with self.subTest(claim=claim):
                    with self.assertRaisesRegex(ValueError, "valid signed-off"):
                        compile_set(cases, output, "dev")
                    self.assertFalse(output.exists())

    def test_rejects_explicit_severity_labels_in_both_snapshots(self):
        labelled_contract = family("f01", "dev")
        for case in labelled_contract:
            case["files"][0]["before"] += "Severity: High\n"
            case["witness"]["contract"] = case["files"][0]["before"]
        deleted_label = family("f01", "dev")
        deleted_label[0]["files"].append({
            "path": "answer.json", "before": '{"severity": "high"}\n', "after": None,
        })
        added_label = family("f01", "dev")
        added_label[0]["files"].append({
            "path": "notes.md", "before": None, "after": "**Severity:** Low\n",
        })
        with tempfile.TemporaryDirectory() as directory:
            for name, cases in (("contract", labelled_contract), ("deleted", deleted_label), ("added", added_label)):
                output = Path(directory) / name
                with self.subTest(snapshot=name):
                    with self.assertRaisesRegex(ValueError, "benchmark label"):
                        compile_set(cases, output, "dev")
                    self.assertFalse(output.exists())

    def test_rejects_bad_witnesses_and_malformed_truth_before_writing(self):
        valid = family("f01", "dev")
        bad = []
        for edit in (
            {"witness": None},
            {"witness": {"kind": "draft"}},
            {"witness": {**valid[0]["witness"], "reviewer": " "}},
            {"witness": {**valid[0]["witness"], "contract": "Unrelated contract"}},
            {"witness": {**valid[0]["witness"], "line": 3}},
            {"witness": {**valid[0]["witness"], "extra": object()}},
            {"witness": {"kind": "dynamic", "failing_digest": "a" * 64, "fixed_digest": "b" * 64,
                         "failing_exit": 0, "fixed_exit": 0}},
            {"truth": {**valid[0]["truth"], "cross_file": 1}},
            {"truth": None},
            {"severity": "high"},
            {"id": "critical-case"},
        ):
            bad.append([{**valid[0], **edit}, *valid[1:]])
        missing = deepcopy(valid)
        del missing[0]["witness"]
        bad.append(missing)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "run"
            for cases in bad:
                with self.assertRaises(ValueError):
                    compile_set(cases, output, "dev")
                self.assertFalse(output.exists())

    def test_rejects_category_over_quota(self):
        cases = family("f04", "sealed", offset=10) + family("f08", "sealed", offset=20)
        for case in cases:
            if case["truth"] is not None:
                case["truth"]["category"] = "dependency"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "sealed"
            with self.assertRaisesRegex(ValueError, "categor"):
                compile_set(cases, output, "sealed")
            self.assertFalse(output.exists())

    def test_compiles_external_sealed_catalog_to_neutral_artifacts(self):
        dev = family("f01", "dev")
        sealed = family("f04", "sealed", offset=10)
        dev[0]["witness"]["contract"] = CONTRACT.replace("\n", "\r\n")
        dev[0]["files"].append({"path": "empty.txt", "before": None, "after": ""})
        dev[1]["files"].append({"path": "empty.txt", "before": "", "after": None})
        sealed[0]["witness"] = {
            "kind": "dynamic",
            "failing_digest": "a" * 64,
            "fixed_digest": "b" * 64,
            "failing_exit": 1,
            "fixed_exit": 0,
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "custodian.json"
            source.write_text(json.dumps(sealed), encoding="utf-8")
            cases = dev + json.loads(source.read_text(encoding="utf-8"))
            first = compile_set(cases, root / "sealed", "sealed")
            second = compile_set(cases[::-1], root / "repeat", "sealed")
            development = compile_set(cases, root / "development", "dev")
            self.assertTrue(first["scoreable"])
            self.assertEqual(first, second)
            self.assertEqual(set(development["cases"]), {case["id"] for case in dev})
            for case in dev[:2]:
                self.assertIn("empty.txt", development["cases"][case["id"]]["paths"])
            self.assertFalse(set(first["cases"]) & set(development["cases"]))
            hash_input = {key: value for key, value in first.items() if key != "manifest_sha256"}
            canonical = json.dumps(hash_input, sort_keys=True, separators=(",", ":")).encode()
            self.assertEqual(first["manifest_sha256"], hashlib.sha256(canonical).hexdigest())
            manifest = (root / "sealed/manifest.json").read_bytes()
            self.assertEqual(manifest, (root / "repeat/manifest.json").read_bytes())
            self.assertEqual(set(first["cases"]), {case["id"] for case in sealed})
            self.assertEqual(first["truth"], {case["id"]: case["truth"] for case in sealed})
            self.assertEqual(set(json.loads(manifest)), set(first["cases"]))
            for artifact in json.loads(manifest).values():
                self.assertEqual(set(artifact), {"base", "patch_sha256", "paths"})
            folder = root / "sealed" / sealed[1]["id"]
            repo = folder / "workshop"
            candidate = (repo / "report.txt").read_bytes()
            history = git(repo, "log", "--format=fuller", "--patch")
            diff = (folder / "change.diff").read_bytes()
            for label in (b"private-reviewer", b"private-root", b"severity", b'"high"'):
                self.assertNotIn(label, manifest + candidate + history + diff)
            private_case = deepcopy(cases)
            private_case[-1]["witness"]["reviewer"] = "other-reviewer"
            third = compile_set(private_case, root / "other", "sealed")
            self.assertNotEqual(first["manifest_sha256"], third["manifest_sha256"])
            self.assertEqual(manifest, (root / "other/manifest.json").read_bytes())
            self.assertFalse((root / "sealed/custodian.json").exists())

    def test_compiles_tracked_pilot_as_dry_run(self):
        cases = json.loads((FIXTURES / "v5-dev.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "pilot"
            manifest = compile_set(cases, output, "pilot")
            self.assertFalse(manifest["scoreable"])
            self.assertEqual(len(manifest["cases"]), 20)
            self.assertEqual(manifest["truth"], {})

    def test_delegates_checkout_separation_to_materializer(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory)
            output = checkout / "artifacts" / "dev"
            with patch("prepare_git_cases.ROOT", checkout / "evals"), self.assertRaises(ValueError):
                compile_set(family("f01", "dev"), output, "dev")
            self.assertFalse(output.parent.exists())
