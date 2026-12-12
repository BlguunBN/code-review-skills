import json
from pathlib import Path
import tempfile
import unittest

from prepare_git_cases import prepare
from record_codex_usage import measure


class GitBenchmarkTests(unittest.TestCase):
    def test_reproducible_multifile_diffs_and_clean_controls(self):
        key = Path(__file__).resolve().parent / "expected-findings/git-cases.json"
        expected = json.loads(key.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second = prepare(root / "one"), prepare(root / "two")
            self.assertEqual(first, second)
            self.assertEqual(set(first), set(expected))
            self.assertTrue(all(len(case["paths"]) >= 2 for case in first.values()))
            self.assertEqual(sum(not case["findings"] for case in expected.values()), 2)
            for case in first:
                prefix = root / "one" / case
                self.assertTrue((prefix / "change.diff").read_bytes().startswith(b"diff --git"))
                self.assertTrue((prefix / "workshop/CONTRACT.md").exists())

    def test_meter_uses_terminal_usage_and_measured_interval(self):
        start = {"timestamp": "2026-01-01T12:00:00Z", "type": "event_msg", "payload": {"type": "task_started"}}
        end = {"timestamp": "2026-01-01T12:00:05.250Z", "type": "event_msg", "payload": {"type": "task_complete"}}
        model = {"type": "turn_context", "payload": {"model": "fixture"}}
        early = {"type": "event_msg", "payload": {"type": "token_count", "info": {"total_token_usage": {"total_tokens": 12}}}}
        usage = {"input_tokens": 20, "cached_input_tokens": 5, "output_tokens": 9, "total_tokens": 29}
        later = {"type": "event_msg", "payload": {"type": "token_count", "info": {"total_token_usage": usage}}}
        self.assertEqual(measure([start, model, early, later, end]), {"model": "fixture", "wall_seconds": 5.25, "usage": usage})
        self.assertIsNone(measure([start, end])["usage"])
        with self.assertRaises(ValueError):
            measure([start, early, end, start, later, end])
