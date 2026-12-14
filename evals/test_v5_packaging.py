from pathlib import Path
import shutil
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "code-quality-gate" / "scripts"
ATTESTER = "attest-report.py"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import runners
import smoke_wheel


class PackagingTests(unittest.TestCase):
    def test_runtime_names_match_checkout_and_wheel_manifest(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        packaged = project["tool"]["setuptools"]["data-files"][
            "share/reviewgate/skills/code-quality-gate/scripts"
        ]
        packaged_names = [Path(path).name for path in packaged]
        runtime = runners.runtime_names()

        self.assertEqual(len(runtime), len(set(runtime)))
        self.assertEqual(len(packaged_names), len(set(packaged_names)))
        self.assertEqual(set(runtime), {path.name for path in SCRIPTS.glob("*.py")} - {ATTESTER})
        self.assertEqual(set(runtime), set(packaged_names) - {ATTESTER})
        self.assertEqual(packaged_names.count(ATTESTER), 1)
        self.assertTrue(all((ROOT / path).is_file() for path in packaged))

    def test_duplicate_manifest_entry_is_rejected_by_smoke_validator(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        packaged = project["tool"]["setuptools"]["data-files"][
            "share/reviewgate/skills/code-quality-gate/scripts"
        ]
        duplicate_manifest = [*packaged, packaged[0]]

        with self.assertRaisesRegex(RuntimeError, "duplicate"):
            smoke_wheel.validate_manifest(
                duplicate_manifest,
                runners.runtime_names(),
                (path.name for path in SCRIPTS.glob("*.py")),
            )

    def _copy_runtime(self, destination, *, omit=None):
        destination.mkdir()
        for name in runners.runtime_names():
            if name == omit:
                continue
            shutil.copyfile(SCRIPTS / name, destination / name)

    def test_fingerprint_fails_when_runtime_module_is_missing(self):
        with tempfile.TemporaryDirectory() as temporary:
            runtime_dir = Path(temporary) / "scripts"
            missing = runners.runtime_names()[-1]
            self._copy_runtime(runtime_dir, omit=missing)
            with patch.object(runners, "HERE", runtime_dir):
                with self.assertRaises(FileNotFoundError):
                    runners.implementation_fingerprint()

    def test_fingerprint_changes_when_runtime_bytes_change(self):
        with tempfile.TemporaryDirectory() as temporary:
            runtime_dir = Path(temporary) / "scripts"
            self._copy_runtime(runtime_dir)
            with patch.object(runners, "HERE", runtime_dir):
                before = runners.implementation_fingerprint()
                module = runtime_dir / runners.runtime_names()[0]
                module.write_bytes(module.read_bytes() + b"\n")
                after = runners.implementation_fingerprint()

        self.assertNotEqual(before, after)
        self.assertEqual(len(before), 64)
        self.assertEqual(len(after), 64)


if __name__ == "__main__":
    unittest.main()
