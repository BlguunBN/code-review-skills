import importlib.util
import unittest
from pathlib import Path

LOOP = Path(__file__).with_name("loop.py")
SPEC = importlib.util.spec_from_file_location("gate_loop", LOOP)
loop = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(loop)


class LoopTests(unittest.TestCase):
    def setUp(self):
        self.state = loop.seed()

    def test_single_active_item(self):
        loop.claim(self.state, "RG-009")
        with self.assertRaises(ValueError):
            loop.claim(self.state, "RG-010")

    def test_done_requires_evidence_and_tests(self):
        loop.claim(self.state, "RG-009")
        with self.assertRaises(ValueError):
            loop.complete(self.state, "RG-009", "", "test_x")
        with self.assertRaises(ValueError):
            loop.complete(self.state, "RG-009", "fixed", "")
        item = loop.complete(self.state, "RG-009", "evidence text", "test_loop")
        self.assertEqual(item["status"], "done")

    def test_next_advances_in_order(self):
        self.assertEqual(loop.nxt(self.state)["id"], "RG-009")
        loop.claim(self.state, "RG-009")
        loop.complete(self.state, "RG-009", "e", "t")
        self.assertEqual(loop.nxt(self.state)["id"], "RG-010")

    def test_block_requires_reason(self):
        with self.assertRaises(ValueError):
            loop.block(self.state, "RG-012", "")
        item = loop.block(self.state, "RG-012", "owner must pick license")
        self.assertEqual(item["status"], "blocked")
        self.assertEqual(loop.nxt(self.state)["id"], "RG-009")


if __name__ == "__main__":
    unittest.main()
