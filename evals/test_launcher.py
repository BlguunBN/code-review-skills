import contextlib
import importlib.util
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "reviewgate.py"


def load_launcher(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def stub(marker):
    return f"def main():\n    print({marker!r})\n    return 0\n"


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.prefix = self.root / "prefix"
        self.installed = (self.prefix / "share" / "reviewgate" / "skills"
                          / "code-quality-gate" / "scripts")
        self.installed.mkdir(parents=True)
        (self.installed / "review.py").write_text(stub("installed"), encoding="utf-8")
        self.checkout = self.root / "checkout"
        self.decoy = self.checkout / "skills" / "code-quality-gate" / "scripts"
        self.decoy.mkdir(parents=True)
        (self.decoy / "review.py").write_text(stub("decoy"), encoding="utf-8")
        launcher_copy = self.checkout / "reviewgate.py"
        launcher_copy.write_text(LAUNCHER.read_text(encoding="utf-8"), encoding="utf-8")
        self.module = load_launcher(launcher_copy, "reviewgate_under_test")

    def resolve(self, module=None, prefix=None, argv=(), override=None):
        module = module or self.module
        prefix = prefix or self.prefix
        with mock.patch.object(sys, "prefix", str(prefix)):
            with mock.patch.dict(os.environ):
                if override is None:
                    os.environ.pop("REVIEWGATE_SCRIPTS", None)
                else:
                    os.environ["REVIEWGATE_SCRIPTS"] = str(override)
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    result = module._scripts_dir(list(argv))
        return result, stderr.getvalue()

    def test_installed_share_beats_decoy_checkout(self):
        result, stderr = self.resolve()
        self.assertEqual(result, self.installed)
        self.assertNotIn("REVIEWGATE_SCRIPTS", stderr)

    def test_installed_launcher_ignores_override_even_for_doctor(self):
        result, _ = self.resolve(argv=["doctor"], override=self.root / "elsewhere")
        self.assertEqual(result, self.installed)

    def test_env_override_warns_and_wins_when_not_strict(self):
        override = self.root / "elsewhere"
        result, stderr = self.resolve(prefix=self.root / "empty", argv=["doctor"], override=override)
        self.assertEqual(result, override)
        self.assertIn("trusted input", stderr)

    def test_pre_pr_ignores_override_before_loading(self):
        override = Path("untrusted")
        result, stderr = self.resolve(prefix=self.root / "empty", argv=["pre-pr", "--json"], override=override)
        self.assertNotEqual(result, override)
        self.assertIn("ignored in strict mode", stderr)

    def test_env_override_ignored_under_strict(self):
        override = self.root / "elsewhere"
        result, stderr = self.resolve(prefix=self.root / "empty", argv=["run", "--strict"], override=override)
        self.assertEqual(result, self.decoy)
        self.assertIn("ignored in strict mode", stderr)

    def test_override_ignored_for_strict_sensitive_argv(self):
        override = self.root / "elsewhere"
        cases = (["assemble", "--run-dir", "x"], ["ingest-review", "--file", "x"], ["triage"],
                 ["run", "--strict=true"], ["run", "--str"], ["review", "--strict"],
                 ["resume", "--strict"], ["audit", "--strict"])
        for argv in cases:
            with self.subTest(argv=argv):
                result, stderr = self.resolve(prefix=self.root / "empty", argv=argv, override=override)
                self.assertNotEqual(result, override)
                self.assertIn("ignored in strict mode", stderr)

    def test_dead_assets_branch_removed(self):
        layout = self.root / "assets-only"
        assets = (layout / "reviewgate_assets" / "skills" / "code-quality-gate" / "scripts")
        assets.mkdir(parents=True)
        (assets / "review.py").write_text(stub("assets"), encoding="utf-8")
        launcher_copy = layout / "reviewgate.py"
        launcher_copy.write_text(LAUNCHER.read_text(encoding="utf-8"), encoding="utf-8")
        module = load_launcher(launcher_copy, "reviewgate_assets_only")
        empty_prefix = self.root / "empty-prefix"
        result, _ = self.resolve(module=module, prefix=empty_prefix)
        self.assertEqual(result, layout / "scripts")
        self.assertNotEqual(result, assets)

    def test_main_runs_installed_not_decoy_checkout(self):
        stdout = io.StringIO()
        with mock.patch.object(sys, "prefix", str(self.prefix)):
            with mock.patch.object(sys, "argv", list(sys.argv)):
                with mock.patch.dict(os.environ):
                    os.environ.pop("REVIEWGATE_SCRIPTS", None)
                    with contextlib.redirect_stdout(stdout):
                        with contextlib.redirect_stderr(io.StringIO()):
                            rc = self.module.main([])
        self.assertEqual(rc, 0)
        self.assertEqual(stdout.getvalue().strip(), "installed")


if __name__ == "__main__":
    unittest.main()
