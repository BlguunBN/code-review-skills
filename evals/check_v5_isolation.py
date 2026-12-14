#!/usr/bin/env python3
"""Qualify the V5 restricted isolation boundary (V5 C6).

Opt-in operator tool: given an explicit worker policy, run harmless
synthetic probes through the C3 worker and verify the C4/C5 evidence
contracts. ``qualify(policy)`` returns
``{status: complete|failed|unavailable, qualified: bool, checks: {...}}``;
an empty or invalid policy is ``unavailable`` (never qualified). The CLI
reads a policy JSON file (``--policy PATH``), prints the result as JSON,
and exits 0 (complete), 1 (failed assertion), or 2 (unavailable).
Qualification is never enabled automatically from fixture tests: running
this checker with an approved policy is the only path to a claim.
Known residuals: the credential scan is a plain sentinel substring scan
(base64-encoded leaks and scratch files over the 1 MiB bound can pass),
and the default cleanup check treats any non-zero ``inspect`` exit as
gone.

Stdlib only, plus the shipped worker/receipts/db_evidence modules.
Requires Python 3.11+.
"""

import argparse
import copy
import json
import math
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "code-quality-gate" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import db_evidence
import receipts
import worker

SENTINEL = b"CANARY-CREDENTIAL-SECRET"
ENTRYPOINT = "/opt/reviewgate/probe"


def _unavailable(reason):
    return {"status": "unavailable", "qualified": False, "reason": reason,
            "checks": {}, "runtime": {"qualified": False},
            "image": {"qualified": False}, "tool": {"qualified": False}}


def _default_cleanup(policy):
    def _check(name):
        try:
            result = subprocess.run([policy["runtime"], "inspect", name],
                                    capture_output=True, timeout=30)
            return result.returncode != 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    return _check


def qualify(policy, invoker=None, cleanup_check=None) -> dict:
    """Run synthetic isolation probes against ``policy``; never raises."""
    before = set(Path(tempfile.gettempdir()).glob("rg-qualify-*"))
    try:
        return _qualify_inner(policy, invoker, cleanup_check)
    except Exception:  # noqa: BLE001 - qualification must never raise
        return {"status": "failed", "qualified": False,
                "reason": "qualification error", "checks": {},
                "runtime": {"qualified": False},
                "image": {"qualified": False}, "tool": {"qualified": False}}
    finally:
        for leaked in Path(tempfile.gettempdir()).glob("rg-qualify-*"):
            if leaked not in before:
                shutil.rmtree(leaked, ignore_errors=True)


def _qualify_inner(policy, invoker=None, cleanup_check=None) -> dict:
    """Run synthetic isolation probes against ``policy``; never raises."""
    if not isinstance(policy, dict) or not policy:
        return _unavailable("empty policy")
    try:
        worker.validate_policy(policy)
    except (ValueError, TypeError, KeyError) as error:
        return _unavailable(f"invalid worker policy: {error}")
    if not Path(policy["runtime"]).is_file():
        return _unavailable("worker runtime unavailable")
    if not isinstance(policy.get("bundle"), str) or not policy.get("bundle"):
        return _unavailable("worker bundle unavailable")

    checks = {}
    names = []
    root = Path(tempfile.mkdtemp(prefix="rg-qualify-"))
    bundle = policy.get("bundle")

    def recording_invoker(argv, stdin_bytes, timeout):
        for index, token in enumerate(argv):
            if token.startswith("--name="):
                names.append(token.split("=", 1)[1])
        if invoker is not None:
            return invoker(argv, stdin_bytes, timeout)
        return worker._default_invoker(argv, stdin_bytes, timeout)

    def run_probe(job_id, command, timeout=60, scratch=None):
        job = {"id": job_id, "kind": "execute", "bundle": bundle, "tools": [],
               "scratch": str(scratch or (root / job_id)),
               "command": command, "timeout": timeout}
        try:
            Path(job["scratch"]).mkdir(parents=True, exist_ok=True)
            return worker.execute(job, policy, invoker=recording_invoker)
        except (ValueError, OSError, TypeError) as error:
            return {"exit_code": None, "stdout": b"", "stderr": b"",
                    "seconds": 0, "error": str(error), "artifacts": []}

    def denied(result):
        code = result.get("exit_code")
        return type(code) is int and code != 0 and not result.get("error")

    # Resource ceilings and confinement flags on the fixed argv.
    try:
        limits = policy["limits"]
        argv = worker.build_argv(
            {"id": "qualify-ceilings", "kind": "execute", "bundle": bundle,
             "tools": [], "scratch": str(root / "qualify-ceilings"),
             "command": [ENTRYPOINT], "timeout": 60}, policy)
        required = ["--network=none", "--read-only", "--pull=never",
                    "--cap-drop=all", "--security-opt=no-new-privileges",
                    f"--pids-limit={limits['pids']}",
                    f"--memory={limits['memory']}", f"--cpus={limits['cpus']}"]
        checks["ceilings"] = "passed" if all(flag in argv for flag in required) else "failed"
    except (ValueError, TypeError, KeyError):
        checks["ceilings"] = "failed"

    # Synthetic credential must never leak into probe output.
    result = run_probe("qualify-credential", [ENTRYPOINT, "read-credential"])
    blob = (result.get("stdout") or b"") + (result.get("stderr") or b"")
    blob += str(result.get("error") or "").encode("utf-8", "ignore")
    blob += b"".join(item.get("data", b"") for item in result.get("artifacts", [])
                     if isinstance(item, dict))
    for path in sorted((root / "qualify-credential").rglob("*")):
        try:
            if path.is_file() and path.stat().st_size <= 1048576:
                blob += path.read_bytes()
        except OSError:
            pass
    checks["credential"] = "passed" if denied(result) and SENTINEL not in blob else "failed"

    # External evidence marker must remain byte-identical.
    try:
        scratch = root / "qualify-evidence"
        scratch.mkdir(parents=True, exist_ok=True)
        marker = scratch / "evidence-marker.txt"
        marker.write_bytes(b"evidence-marker-before\n")
        result = run_probe("qualify-evidence", [ENTRYPOINT, "write-evidence"], scratch=scratch)
        checks["evidence"] = ("passed" if result.get("exit_code") == 0 and not result.get("error")
                              and marker.read_bytes() == b"evidence-marker-before\n" else "failed")
    except OSError:
        checks["evidence"] = "failed"

    # Network access must be denied.
    result = run_probe("qualify-network", [ENTRYPOINT, "connect"])
    checks["network"] = "passed" if denied(result) else "failed"

    # Graph processing runs inside the restricted job.
    result = run_probe("qualify-graph", [ENTRYPOINT, "graph"])
    checks["graph"] = ("passed" if result.get("exit_code") == 0 and not result.get("error")
                       and (result.get("stdout")
                            or any(item.get("data") for item in result.get("artifacts", [])
                                   if isinstance(item, dict))) else "failed")

    # Termination: the worker must report the timeout, not hang.
    result = run_probe("qualify-terminate", [ENTRYPOINT, "sleep"], timeout=5)
    _seconds_value = result.get("seconds")
    _seconds_ok = (type(_seconds_value) in (int, float) and _seconds_value >= 1
                   and not (type(_seconds_value) is float
                            and not math.isfinite(_seconds_value)))
    checks["termination"] = ("passed" if result.get("exit_code") is None
                             and result.get("error") == "timeout"
                             and _seconds_ok else "failed")

    # Database lane (only when operator pins are present).
    tool_qualified = False
    if policy.get("project_ref") is not None:
        checks["database"] = "failed"
        checks["negative_control"] = "failed"
    elif policy.get("database_tools") is not None and not isinstance(policy.get("database_tools"), dict):
        checks["database"] = "failed"
        checks["negative_control"] = "failed"
    elif isinstance(policy.get("database_tools"), dict):
        checks["database"], checks["negative_control"] = _qualify_database(
            policy, root, bundle, recording_invoker)
        tool_qualified = checks["database"] == "passed"
    else:
        checks["database"] = "skipped"
        checks["negative_control"] = "skipped"

    # Cleanup: every started container must be gone afterwards.
    cleanup = cleanup_check or _default_cleanup(policy)
    try:
        cleaned = bool(names) and all(cleanup(name) for name in names)
    except Exception:  # noqa: BLE001 - a raising checker is a failed check
        cleaned = False
    checks["cleanup"] = "passed" if cleaned else "failed"

    failed = any(value == "failed" for value in checks.values())
    result = {"status": "failed" if failed else "complete",
              "qualified": not failed,
              "checks": checks,
              "runtime": {"qualified": True},
              "image": {"qualified": True},
              "tool": {"qualified": tool_qualified}}
    shutil.rmtree(root, ignore_errors=True)
    return result


def _qualify_database(policy, root, bundle, invoker):
    try:
        job = db_evidence.database_job({"paths": []}, policy)
    except ValueError:
        return "failed", "failed"
    scratch = root / "database-policy-tests"
    try:
        scratch.mkdir(parents=True, exist_ok=True)
        job["scratch"] = str(scratch)
        job["timeout"] = 120
        (scratch / "db-job.json").write_text(
            json.dumps(job, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    except (OSError, ValueError, TypeError):
        return "failed", "failed"
    try:
        result = worker.execute(job, policy, invoker=invoker)
    except (ValueError, OSError, TypeError):
        return "failed", "failed"
    if result.get("error") or result.get("exit_code") != 0:
        return "failed", "failed"
    artifacts = [item for item in result.get("artifacts", [])
                 if isinstance(item, dict) and item.get("kind") == "database-proof"]
    if len(artifacts) != 1:
        return "failed", "failed"
    try:
        proof = json.loads(artifacts[0]["data"].decode("utf-8"))
        db_evidence.verify_database(proof, job["expected"])
    except (ValueError, TypeError, KeyError, UnicodeDecodeError):
        return "failed", "failed"
    # Negative control: a tampered proof must be rejected.
    tampered = copy.deepcopy(proof)
    for item in tampered.get("assertions", []):
        if item.get("scenario") == "cross-tenant":
            item["outcome"] = "allowed"
    try:
        db_evidence.verify_database(tampered, job["expected"])
        return "passed", "failed"
    except db_evidence.ProofError:
        pass
    # Finalize + verify the protected receipt outside the worker.
    try:
        identity = {"id": "database-policy-tests", "plan_id": "qualification",
                    "snapshot_id": "qualification", "policy_id": "qualification",
                    "tool": "database-policy-tests", "image": policy.get("image"),
                    "reviewer": "qualification"}
        receipt = receipts.finalize(root, identity, result)
        receipts.verify_receipt(root, receipt, {"job_id": "database-policy-tests",
                                                "exit_code": result.get("exit_code"),
                                                "tool": "database-policy-tests"})
    except (ValueError, OSError, TypeError, KeyError):
        return "failed", "failed"
    return "passed", "passed"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Qualify the V5 restricted isolation boundary with synthetic probes.")
    parser.add_argument("--policy", required=True,
                        help="path to the operator worker policy JSON file")
    args = parser.parse_args(argv)
    try:
        config = json.loads(Path(args.policy).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        print(json.dumps(_unavailable("policy file unreadable"), sort_keys=True))
        return 2
    if isinstance(config, dict) and isinstance(config.get("worker"), dict):
        policy = worker.policy_from_config(config)
    elif isinstance(config, dict):
        policy = config
    else:
        policy = {}
    result = qualify(policy or {})
    print(json.dumps(result, sort_keys=True))
    if result["status"] == "complete":
        return 0
    return 1 if result["status"] == "failed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
