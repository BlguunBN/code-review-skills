#!/usr/bin/env python3
"""Single-item deep-fix loop over evals/loop_state.json.

One item in_progress at a time. An item closes only with evidence
and test names recorded. Blocked items need an owner decision.
"""
import argparse
import json
import sys
from pathlib import Path

STATE_PATH = Path(__file__).with_name("loop_state.json")

ITEMS = [
    ("RG-009", "Envelope self-attestation from state.json", "done-criteria: forged dict flag never yields verified_pass"),
    ("RG-010", "Ingested execution trust at attestation", "empty accepted execution alone never attests verified"),
    ("RG-001", "Execution isolation and env allowlist", "child env scrubbed, cwd inside workspace"),
    ("RG-006", "Trusted config roots", "explicit config provenance enforced at attestation"),
    ("RG-003", "Attestation proves execution", "mandatory pinned HMAC in strict mode"),
    ("RG-008", "Launcher override hardening", "REVIEWGATE_SCRIPTS cannot shadow installed assets silently"),
    ("RG-004", "Supabase expected-state binding", "expected schema manifest, not hash alone"),
    ("RG-012", "License for original material", "owner decision: pick license text"),
    ("RG-005", "Coverage honesty", "coverage claims carry artifact-bound semantics"),
    ("RG-002", "Content-aware risk routing v2", "stdlib ast and churn input alongside patterns"),
    ("RG-007", "Split review.py monolith", "review.py under 400 lines, suites green"),
    ("RG-011", "Benchmark evidence V4.3", "owner decision: budget and models, then pre-registered runs"),
]


def seed():
    return {"items": [
        {"id": i, "title": t, "criteria": c, "status": "pending",
         "evidence": "", "tests": "", "block_reason": ""}
        for i, t, c in ITEMS]}


def load(path=STATE_PATH):
    if Path(path).is_file():
        return json.loads(Path(path).read_text(encoding="utf-8"))
    state = seed()
    save(state, path)
    return state


def save(state, path=STATE_PATH):
    Path(path).write_text(json.dumps(state, indent=2) + chr(10), encoding="utf-8", newline=chr(10))


def find(state, item_id):
    for item in state["items"]:
        if item["id"] == item_id:
            return item
    raise ValueError(f"unknown item {item_id}")


def current(state):
    for item in state["items"]:
        if item["status"] == "in_progress":
            return item
    return None


def nxt(state):
    for item in state["items"]:
        if item["status"] == "pending":
            return item
    return None


def claim(state, item_id):
    item = find(state, item_id)
    active = current(state)
    if active is not None:
        raise ValueError(f"{active['id']} is in progress; finish it first")
    if item["status"] != "pending":
        raise ValueError(f"{item_id} status is {item['status']}, not pending")
    item["status"] = "in_progress"
    return item


def complete(state, item_id, evidence, tests):
    item = find(state, item_id)
    if item["status"] != "in_progress":
        raise ValueError(f"{item_id} is not in progress")
    if not evidence.strip() or not tests.strip():
        raise ValueError("evidence and tests are required to close an item")
    item["status"] = "done"
    item["evidence"] = evidence
    item["tests"] = tests
    return item


def block(state, item_id, reason):
    item = find(state, item_id)
    if item["status"] not in ("pending", "in_progress"):
        raise ValueError(f"{item_id} status is {item['status']}")
    if not reason.strip():
        raise ValueError("block reason required")
    item["status"] = "blocked"
    item["block_reason"] = reason
    return item


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    sub.add_parser("next")
    p = sub.add_parser("claim"); p.add_argument("item")
    p = sub.add_parser("done"); p.add_argument("item")
    p.add_argument("--evidence", required=True); p.add_argument("--tests", required=True)
    p = sub.add_parser("block"); p.add_argument("item"); p.add_argument("--reason", required=True)
    args = parser.parse_args(argv)
    state = load()
    try:
        if args.cmd == "status":
            print(json.dumps(state, indent=2))
        elif args.cmd == "next":
            item = current(state) or nxt(state)
            print(json.dumps(item, indent=2) if item else "all items closed or blocked")
        elif args.cmd == "claim":
            print(json.dumps(claim(state, args.item), indent=2))
        elif args.cmd == "done":
            print(json.dumps(complete(state, args.item, args.evidence, args.tests), indent=2))
        elif args.cmd == "block":
            print(json.dumps(block(state, args.item, args.reason), indent=2))
    except ValueError as error:
        print(f"loop: {error}", file=sys.stderr)
        return 2
    save(state)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
