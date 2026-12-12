#!/usr/bin/env python3
"""Trusted evidence producer for strict verification. Requires Python 3.11.

Run by the operator or a protected workflow, outside implementation-agent
control. Verifies that every execution artifact referenced by the report
exists under --artifact-root with the recorded SHA-256, and that each
deterministic scanner's finding inventory recomputes to exactly the finding
references recorded for that execution. Emits the attestation JSON consumed
by verify-report.py in strict mode. Hashes prove integrity only; run this
producer where the artifacts and issuer identity are trusted.
"""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("review_cli", HERE / "review.py")
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)


CHECK_TO_TOOL = {check_id: tool for tool, (check_id, _args) in review.TOOL_SPECS.items() if check_id}


def inventory_for(tool, raw_bytes, repo):
    parser = review.PARSERS.get(tool)
    if parser is None:
        return None
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError(f"unparseable scanner artifact for {tool}") from error
    return {finding["fingerprint"]: (finding["severity"], finding.get("category"))
            for finding in parser(data, repo)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report")
    parser.add_argument("--run-dir", required=True, help="directory holding plan.json and raw artifacts")
    parser.add_argument("--repo", default=".")
    parser.add_argument("--registry")
    parser.add_argument("--issuer", required=True)
    parser.add_argument("--output")
    args = parser.parse_args()
    try:
        run_dir = Path(args.run_dir)
        plan = review.load_json(run_dir / "plan.json")
        report_bytes = Path(args.report).read_bytes()
        report = json.loads(report_bytes)
        if report.get("plan_id") != plan["plan_id"] or report.get("snapshot_id") != plan["snapshot_id"]:
            raise ValueError("report does not bind this plan")
        findings = {item["fingerprint"]: item for item in report["findings"]}
        run_root = run_dir.resolve()
        verified_runs, unchecked = [], []
        records = [*report["checks"], *report["reviews"]]
        for item in records:
            execution = item.get("execution")
            if not execution:
                continue
            verified_runs.append(execution["reference"])
            expected = set(item["finding_refs"])
            inventory = {}
            inventoried = False
            for artifact in execution["artifacts"]:
                path = (run_dir / artifact["reference"]).resolve()
                if run_root not in path.parents:
                    raise ValueError(f"artifact escapes run directory: {artifact['reference']}")
                if not path.is_file():
                    raise ValueError(f"missing artifact {artifact['reference']} for {execution['reference']}")
                raw_bytes = path.read_bytes()
                if hashlib.sha256(raw_bytes).hexdigest() != artifact["sha256"]:
                    raise ValueError(f"artifact hash mismatch: {artifact['reference']}")
                if path.suffix == ".json":
                    found = inventory_for(execution["tool"], raw_bytes, Path(args.repo).resolve())
                    if found is not None:
                        inventoried = True
                        inventory.update(found)
            mapped_tool = CHECK_TO_TOOL.get(item.get("id"))
            if mapped_tool is not None and execution["tool"] != mapped_tool:
                raise ValueError(f"execution {execution['reference']} tool does not match check {item.get('id')}")
            if mapped_tool is not None or execution["tool"] in review.PARSERS:
                if not inventoried:
                    raise ValueError(f"no recomputable scanner artifact for {execution['reference']}")
                if set(inventory) != expected:
                    raise ValueError(
                        f"finding inventory mismatch for {execution['reference']}: "
                        f"raw={len(inventory)} report={len(expected)}")
                for fingerprint, (severity, category) in inventory.items():
                    recorded = findings.get(fingerprint)
                    if recorded is None:
                        raise ValueError(f"execution {execution['reference']} references findings missing from the report")
                    if recorded["severity"] != severity or recorded.get("category") != category:
                        raise ValueError(f"finding {fingerprint} severity or category downgraded in report")
            elif not inventoried:
                unchecked.append(execution["reference"])
            unknown = expected - set(findings)
            if unknown:
                raise ValueError(f"execution {execution['reference']} references findings missing from the report")
        attestation = {"version": 1, "issuer": args.issuer, "plan_id": plan["plan_id"],
                       "report_sha256": hashlib.sha256(report_bytes).hexdigest(),
                       "registry_sha256": review.sha256_file(args.registry) if args.registry else None,
                       "verified_runs": sorted(set(verified_runs))}
        if unchecked:
            print(f"attest: inventory not recomputed for runs: {', '.join(sorted(set(unchecked)))}", file=sys.stderr)
        payload = json.dumps(attestation, indent=2) + "\n"
        if args.output:
            Path(args.output).write_text(payload, encoding="utf-8", newline="\n")
        else:
            print(payload, end="")
        return 0
    except (ValueError, OSError, json.JSONDecodeError) as error:
        print(f"attest: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
