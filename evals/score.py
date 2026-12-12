#!/usr/bin/env python3
"""Score a manually adjudicated set of findings against the frozen answer key."""

import argparse
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def score(key, report):
    reviewed = report["reviewed"]
    if len(reviewed) != len(set(reviewed)) or not set(reviewed) <= set(key):
        raise ValueError("reviewed cases must be unique corpus IDs")
    expected = {(case, item["id"]): item["severity"] for case in reviewed for item in key[case]["findings"]}
    found = {(item["case"], item["finding"]) for item in report["findings"]}
    if len(found) != len(report["findings"]) or any(case not in reviewed for case, _ in found):
        raise ValueError("findings must belong to reviewed cases and have distinct root causes")
    true_positives = len(found & expected.keys())
    missed = expected.keys() - found
    return {
        "total_cases": len(key), "reviewed_cases": len(reviewed), "true_positives": true_positives,
        "false_positives": len(found - expected.keys()), "missed_findings": len(missed),
        "missed_high_or_critical": sum(expected[issue] in ("high", "critical") for issue in missed),
        "precision": true_positives / len(found) if found else None,
        "recall": true_positives / len(expected) if expected else None,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--key", type=Path, default=ROOT / "expected-findings/cases.json")
    arguments = parser.parse_args()
    key = json.loads(arguments.key.read_text(encoding="utf-8"))
    print(json.dumps(score(key, json.loads(arguments.report.read_text(encoding="utf-8-sig"))), indent=2))
