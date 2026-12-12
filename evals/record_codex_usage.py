#!/usr/bin/env python3
"""Read timing and provider counters from an isolated single-turn Codex trace."""

import argparse
from datetime import datetime
from decimal import Decimal
import json
from pathlib import Path


def measure(trace):
    starts, ends = [], []
    model, usage = None, None
    for event in trace:
        payload = event.get("payload", {})
        if event.get("type") == "turn_context":
            model = payload.get("model")
        if event.get("type") != "event_msg":
            continue
        kind = payload.get("type")
        if kind == "task_started":
            starts.append(datetime.fromisoformat(event["timestamp"]))
        if kind == "task_complete":
            ends.append(datetime.fromisoformat(event["timestamp"]))
        if kind == "token_count" and payload.get("info"):
            usage = payload["info"].get("total_token_usage", usage)
    if len(starts) != 1 or len(ends) != 1 or ends[0] < starts[0]:
        raise ValueError("expected exactly one completed turn; use a fresh session for each run")
    return {"model": model, "wall_seconds": (ends[0] - starts[0]).total_seconds(), "usage": usage}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    parser.add_argument("--billed-usd", type=Decimal, help="Actual amount from a run-specific billing record")
    parser.add_argument("--billing-reference", help="Reference to the trusted billing record")
    args = parser.parse_args()
    if (args.billed_usd is None) != (args.billing_reference is None):
        parser.error("provide both a billed amount and its billing reference, or neither")
    if args.billed_usd is not None and (not args.billed_usd.is_finite() or args.billed_usd < 0):
        parser.error("billed amount must be finite and nonnegative")
    with args.trace.open(encoding="utf-8-sig") as trace_file:
        result = measure(json.loads(line) for line in trace_file if line.strip())
    result["cost"] = {"billed_usd": str(args.billed_usd), "reference": args.billing_reference} if args.billed_usd is not None else {
        "billed_usd": None, "status": "no per-run billing record"}
    print(json.dumps(result, indent=2))
