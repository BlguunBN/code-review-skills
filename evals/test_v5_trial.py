from copy import deepcopy
import json
from pathlib import Path
import random
import tempfile
from typing import Any
import unittest

from v5_trial import assign, fixture_results, ledger, write_trial


IDENTITY = {
    "provider": "synthetic",
    "model": "reviewer",
    "revision": "rev-1",
    "effort": "medium",
    "tool_access": ["read"],
}
PROMPT_SHA256 = "c" * 64


def receipt(
    kind="initial", *, tokens: int | None = 10, output: int | None = 5,
    seconds: int | float | None = 12, cost: int | float | None = None, status="complete",
):
    return {
        "kind": kind,
        "status": status,
        "input_tokens": tokens,
        "output_tokens": output,
        "wall_seconds": seconds,
        "cost_usd": cost,
    }


def result(job, *, candidate="a" * 64, status="complete", attempts=None):
    return {
        "case_id": job[0],
        "arm": job[1],
        "candidate_sha256": candidate,
        "status": status,
        "attempts": [receipt(status=status)] if attempts is None else attempts,
        "identity": deepcopy(IDENTITY),
        "prompt_sha256": PROMPT_SHA256,
        "response": "",
    }


class TrialTests(unittest.TestCase):
    def test_assignment_is_seeded_and_balanced_without_touching_global_random(self):
        ids = ["c3", "c1", "c2"]
        before = random.getstate()
        jobs = assign(ids, 17)
        self.assertEqual(random.getstate(), before)
        self.assertEqual(jobs, assign(ids[::-1], 17))
        self.assertEqual(len(set(jobs)), 9)
        for index in range(3):
            group = jobs[index * 3:index * 3 + 3]
            self.assertEqual(len({case for case, _ in group}), 1)
            self.assertEqual({arm for _, arm in group}, {"plain", "context", "full"})
        self.assertEqual({jobs[index][1] for index in (0, 3, 6)}, {"plain", "context", "full"})
        for invalid in ([], ["c1", "c1"], [" "], ["c1", None]):
            with self.assertRaises(ValueError):
                assign(invalid, 17)
        bad_seeds: list[Any] = [True, -1, "17"]
        for seed in bad_seeds:
            with self.assertRaises(ValueError):
                assign(ids, seed)

    def test_ledger_keeps_every_assigned_result_and_failure(self):
        jobs = assign(["c1", "c2"], 17)
        self.assertEqual(len(set(jobs)), 6)
        self.assertEqual([row["status"] for row in ledger(jobs, [])], ["missing"] * 6)
        states = ["timeout", "error", "incomplete", "complete"]
        results = [result(job, status=state) for job, state in zip(jobs, states)]
        rows = ledger(jobs, results[::-1])
        self.assertEqual([(r["case_id"], r["arm"]) for r in rows], jobs)
        self.assertEqual([r["status"] for r in rows], states + ["missing", "missing"])
        self.assertEqual(rows[0]["prompt_sha256"], PROMPT_SHA256)
        for field in ("input_tokens", "output_tokens", "cost_usd", "wall_seconds"):
            self.assertIsNone(rows[-1][field])
        self.assertFalse(rows[-1]["comparable"])

    def test_ledger_fails_on_invalid_result_receipts(self):
        jobs = assign(["c1"], 17)
        first = result(jobs[0])
        for invalid in (
            [first, first],
            [first, result(jobs[1], candidate="b" * 64)],
            [result(("foreign", "plain"))],
            [{**first, "status": "missing"}],
            [{**first, "attempts": []}],
            [{**first, "attempts": [receipt(tokens=True)]}],
            [{**first, "attempts": [receipt(output=-1)]}],
            [{**first, "attempts": [receipt(seconds=float("inf"))]}],
            [{**first, "attempts": [receipt(cost=float("nan"))]}],
            [{**first, "candidate_sha256": "not a digest"}],
            [{**first, "identity": {**IDENTITY, "tool_access": ["read", "read"]}}],
            [{key: value for key, value in first.items() if key != "prompt_sha256"}],
            [{**first, "prompt_sha256": "invalid"}],
        ):
            with self.assertRaises(ValueError):
                ledger(jobs, invalid)
        with self.assertRaises(ValueError):
            ledger(jobs + [jobs[0]], [])
        with self.assertRaises(ValueError):
            ledger([("c1", "unknown")], [])

    def test_requires_all_arms_for_each_case_before_import(self):
        jobs = assign(["c1", "c2"], 17)
        for invalid in ([], jobs[:-1]):
            with self.subTest(jobs=invalid, importer="ledger"), self.assertRaises(ValueError):
                ledger(invalid, [])
            with self.subTest(jobs=invalid, importer="fixture"), self.assertRaises(ValueError):
                fixture_results(invalid)
        rows = ledger(jobs, [result(job) for job in jobs[:-1]])
        self.assertEqual(len(rows), 6)
        self.assertEqual(rows[-1]["status"], "missing")
        self.assertEqual((rows[-1]["case_id"], rows[-1]["arm"]), jobs[-1])
        self.assertEqual(rows[0]["prompt_sha256"], PROMPT_SHA256)

    def test_completion_requires_a_successful_final_review_attempt(self):
        jobs = assign(["c1"], 17)
        for attempts in (
            [receipt(status="timeout")],
            [receipt("challenge")],
            [receipt(), receipt()],
            [receipt("retry"), receipt()],
            [receipt(), receipt("retry", status="timeout"), receipt("challenge")],
        ):
            with self.subTest(attempts=attempts), self.assertRaises(ValueError):
                ledger(jobs, [result(jobs[0], attempts=attempts)])
        attempts = [receipt(status="timeout"), receipt("retry"), receipt("challenge")]
        row = ledger(jobs, [result(jobs[0], attempts=attempts)])[0]
        self.assertEqual(row["status"], "complete")
        self.assertEqual(row["attempts"], attempts)

    def test_attempts_charge_arm_tokens_and_candidate_wall_even_on_timeout(self):
        jobs = assign(["c1", "c2"], 17)
        results = [result(job, attempts=[receipt(seconds=500)]) for job in jobs]
        first = next(r for r in results if r["case_id"] == "c1" and r["arm"] == "full")
        first["status"] = "timeout"
        first["attempts"] = [
            receipt(tokens=60_000, output=10_000, seconds=300, cost=0.2),
            receipt("retry", tokens=40_000, output=8_000, seconds=290, cost=0.1, status="timeout"),
            receipt("challenge", tokens=1_000, output=985, seconds=10, cost=0.1),
        ]
        rows = {(r["case_id"], r["arm"]): r for r in ledger(jobs, results)}
        timeout = rows[("c1", "full")]
        self.assertEqual(timeout["status"], "timeout")
        self.assertEqual(timeout["attempts"], first["attempts"])
        self.assertEqual(timeout["arm_tokens"], 120_000)
        self.assertEqual(timeout["wall_seconds"], 600)
        self.assertAlmostEqual(timeout["cost_usd"], 0.4)
        self.assertTrue(timeout["comparable"])
        self.assertTrue(rows[("c2", "full")]["comparable"])
        first["attempts"][-1]["output_tokens"] += 1
        first["attempts"][-1]["wall_seconds"] += 1
        rows = {(r["case_id"], r["arm"]): r for r in ledger(jobs, results)}
        for case in ("c1", "c2"):
            row = rows[(case, "full")]
            self.assertEqual(row["arm_tokens"], 120_001)
            self.assertEqual(row["token_budget"], "over")
            self.assertFalse(row["comparable"])
        self.assertEqual(rows[("c1", "full")]["wall_budget"], "over")
        self.assertEqual(rows[("c2", "full")]["wall_budget"], "within")
        self.assertFalse(rows[("c1", "plain")]["comparable"])
        self.assertTrue(rows[("c1", "context")]["comparable"])

    def test_known_overage_is_visible_even_if_another_measurement_is_unknown(self):
        jobs = assign(["c1", "c2"], 17)
        attempt = receipt(tokens=120_001, output=None, seconds=601)
        run = result(("c1", "full"), attempts=[attempt, receipt("challenge", seconds=None)])
        rows = {(r["case_id"], r["arm"]): r for r in ledger(jobs, [run])}
        row = rows[("c1", "full")]
        self.assertIsNone(row["arm_tokens"])
        self.assertIsNone(row["wall_seconds"])
        self.assertEqual(row["token_budget"], "over")
        self.assertEqual(row["wall_budget"], "over")
        self.assertFalse(row["comparable"])

    def test_unknown_measurements_and_unmatched_identity_withhold_comparison(self):
        jobs = assign(["c1"], 17)
        results = {job[1]: result(job) for job in jobs}
        rows = {r["arm"]: r for r in ledger(jobs, list(results.values()))}
        self.assertIsNone(rows["full"]["cost_usd"])
        self.assertTrue(rows["full"]["comparable"])
        for field, value in (("revision", "rev-2"), ("effort", None), ("tool_access", [])):
            changed = deepcopy(results)
            changed["full"]["identity"][field] = value
            rows = {r["arm"]: r for r in ledger(jobs, list(changed.values()))}
            self.assertFalse(rows["full"]["comparable"])
        results["full"]["attempts"].append(receipt("challenge", tokens=None, seconds=None))
        rows = {r["arm"]: r for r in ledger(jobs, list(results.values()))}
        self.assertIsNone(rows["full"]["input_tokens"])
        self.assertIsNone(rows["full"]["wall_seconds"])
        self.assertEqual(rows["full"]["token_budget"], "unknown")
        self.assertEqual(rows["full"]["wall_budget"], "unknown")
        self.assertFalse(rows["full"]["comparable"])

    def test_pilot_generates_60_incomparable_offline_rows(self):
        fixture = Path(__file__).resolve().parent / "fixtures/v5-dev.json"
        ids = [case["id"] for case in json.loads(fixture.read_text(encoding="utf-8"))]
        jobs = assign(ids, 17)
        results = fixture_results(jobs)
        self.assertEqual(results, fixture_results(jobs))
        self.assertEqual(len(set(jobs)), 60)
        for rows in (results, ledger(jobs, results)):
            self.assertEqual(len(rows), 60)
            self.assertEqual({(row["case_id"], row["arm"]) for row in rows}, set(jobs))
            for row in rows:
                self.assertEqual(row["status"], "complete")
                self.assertEqual(row["response"], "")
                self.assertTrue(row["fixture"])
                self.assertFalse(row["comparable"])
                self.assertNotIn("prompt_sha256", row)
                for field in ("input_tokens", "output_tokens", "wall_seconds", "cost_usd"):
                    self.assertEqual(row[field], 0)

    def test_trial_manifest_is_canonical_closed_and_create_only(self):
        arms = {
            arm: {**IDENTITY, "prompt_sha256": digit * 64}
            for arm, digit in (("plain", "a"), ("context", "b"), ("full", "c"))
        }
        digest = "d" * 64
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trial.json"
            write_trial(path, seed=17, arms=arms, source_inventory_sha256=digest)
            original = path.read_bytes()
            trial = json.loads(original)
            self.assertEqual(trial["arms"], arms)
            self.assertEqual(trial["source_inventory_sha256"], digest)
            self.assertEqual(trial["schema_version"], 1)
            self.assertEqual(trial["seed"], 17)
            self.assertEqual(trial["ceilings"], {"tokens_per_arm": 120_000, "wall_seconds_per_case_arm": 600})
            self.assertEqual(trial["model_layout"], "homogeneous")
            self.assertTrue(trial["primary_model_match"])
            with self.assertRaises(FileExistsError):
                write_trial(path, seed=18, arms=arms, source_inventory_sha256=digest)
            self.assertEqual(path.read_bytes(), original)
            second = Path(directory) / "repeat.json"
            write_trial(second, seed=17, arms=dict(reversed(list(arms.items()))), source_inventory_sha256=digest)
            self.assertEqual(second.read_bytes(), original)
            invalid = Path(directory) / "invalid.json"
            for bad_arms, bad_digest in (
                ({**arms, "full": {**arms["full"], "prompt": "raw prompt"}}, digest),
                ({**arms, "full": {**arms["full"], "prompt_sha256": "A" * 64}}, digest),
                ({"plain": arms["plain"]}, digest),
                (arms, "invalid"),
            ):
                with self.assertRaises(ValueError):
                    write_trial(invalid, seed=17, arms=bad_arms, source_inventory_sha256=bad_digest)
                self.assertFalse(invalid.exists())
            for revision, layout in ((None, "unknown"), ("rev-2", "heterogeneous")):
                changed = {**arms, "full": {**arms["full"], "revision": revision}}
                output = Path(directory) / f"{layout}.json"
                write_trial(output, seed=17, arms=changed, source_inventory_sha256=digest)
                trial = json.loads(output.read_bytes())
                self.assertEqual(trial["model_layout"], layout)
                self.assertFalse(trial["primary_model_match"])
                self.assertEqual(trial["arms"]["full"]["revision"], revision)
