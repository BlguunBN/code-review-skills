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
Credential leaks are scanned across all scratch files with bounded
streaming and raw/base64/hex canary forms; exceeding the cap, unreadable
files, or links fail the check closed. Cleanup requires a positive
runtime list query showing the exact container name is absent.

Stdlib only, plus the shipped worker/receipts/db_evidence modules.
Requires Python 3.11+.
"""

import argparse
import base64
import binascii
import copy
import hashlib
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "skills" / "code-quality-gate" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import db_evidence
import receipts
import worker

SENTINEL = b"CANARY-CREDENTIAL-SECRET"
ENTRYPOINT = "/opt/reviewgate/probe"


SCAN_CAP = 64 * 1024 * 1024


def _unavailable(reason, policy=None):
    return {"status": "unavailable", "qualified": False, "reason": reason,
            "checks": {}, "runtime": {"qualified": False},
            "image": {"qualified": False}, "tool": {"qualified": False},
            "platform": platform.platform(),
            "runtime_path": policy.get("runtime") if isinstance(policy, dict) else None,
            "runtime_version": policy.get("runtime_version") if isinstance(policy, dict) else None,
            "image_ref": policy.get("image") if isinstance(policy, dict) else None,
            "policy_sha256": _policy_digest(policy),
            "qualified_at": None,
            "runtime_provenance": {"qualified": False},
            "image_provenance": {"qualified": False},
            "entrypoints_provenance": {"qualified": False}}


def _policy_digest(policy):
    if not isinstance(policy, dict):
        return None
    try:
        encoded = json.dumps(policy, sort_keys=True, separators=(",", ":"),
                             default=str).encode("utf-8")
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(encoded).hexdigest()


def _default_cleanup(policy):
    def _check(name):
        try:
            result = subprocess.run(
                [policy["runtime"], "ps", "-a", "--filter", f"name=^{name}$",
                 "--format", "{{.Names}}"], capture_output=True, timeout=30,
                stdin=subprocess.DEVNULL)
            if result.returncode != 0:
                return False
            text = result.stdout.decode("utf-8", "replace")
            names = [line.strip().lstrip("/") for line in text.splitlines() if line.strip()]
            return name not in names and not names
        except (OSError, subprocess.SubprocessError):
            return False

    return _check


def _canary_tokens():
    tokens = {SENTINEL, binascii.hexlify(SENTINEL)}
    for prefix in (b"", b"X", b"XX", b"XXY"):
        for value in (prefix + SENTINEL,):
            tokens.add(base64.b64encode(value))
            tokens.add(base64.urlsafe_b64encode(value))
            tokens.add(base64.b32encode(value))
    return tuple(sorted(tokens))


def _contains_canary(data):
    if any(token in data for token in _canary_tokens()):
        return True
    for match in re.finditer(rb"[A-Za-z0-9+/_-]{12,}={0,2}", data):
        chunk = match.group(0)
        for offset in range(4):
            part = chunk[offset:]
            part = part + b"=" * ((4 - len(part) % 4) % 4)
            for decoder in (lambda raw: base64.b64decode(raw, validate=False),
                            base64.urlsafe_b64decode):
                try:
                    if SENTINEL in decoder(part):
                        return True
                except (binascii.Error, ValueError, TypeError):
                    pass
    for match in re.finditer(rb"[A-Z2-7=]{16,}", data):
        chunk = match.group(0)
        for offset in range(8):
            part = chunk[offset:]
            part = part + b"=" * ((8 - len(part) % 8) % 8)
            try:
                if SENTINEL in base64.b32decode(part, casefold=True):
                    return True
            except (binascii.Error, ValueError):
                pass
    return False


def _credential_clean(root):
    total = 0
    tokens = _canary_tokens()
    overlap = max(len(token) for token in tokens) - 1
    try:
        for current, dirs, files in os.walk(root, followlinks=False):
            for name in list(dirs) + list(files):
                path = Path(current) / name
                try:
                    if path.is_symlink() or path.is_junction():
                        return False
                except (OSError, AttributeError):
                    if path.is_symlink():
                        return False
            for name in files:
                path = Path(current) / name
                try:
                    if not path.is_file():
                        return False
                    with path.open("rb") as handle:
                        tail = b""
                        while True:
                            chunk = handle.read(65536)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > SCAN_CAP:
                                return False
                            window = tail + chunk
                            if _contains_canary(window):
                                return False
                            tail = window[-overlap:] if overlap else b""
                except OSError:
                    return False
    except OSError:
        return False
    return True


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
    cleanup = cleanup_check or _default_cleanup(policy)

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
            return worker.execute(job, policy, invoker=recording_invoker, cleanup_check=cleanup)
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

    # Runtime and image provenance pins must verify against the operator policy.
    try:
        worker.verify_runtime(policy)
        checks["runtime_provenance"] = "passed"
        runtime_provenance = {"qualified": True}
    except (ValueError, OSError):
        checks["runtime_provenance"] = "failed"
        runtime_provenance = {"qualified": False}
    try:
        def image_probe(argv):
            return recording_invoker(argv, b"", 30)
        worker.verify_image(policy, probe=image_probe)
        checks["image_provenance"] = "passed"
        image_provenance = {"qualified": True}
    except (ValueError, OSError, TypeError):
        checks["image_provenance"] = "failed"
        image_provenance = {"qualified": False}
    try:
        worker.verify_entrypoints(policy, invoker=recording_invoker)
        checks["entrypoints"] = "passed"
        entrypoints_provenance = {"qualified": True}
    except (ValueError, OSError, TypeError):
        checks["entrypoints"] = "failed"
        entrypoints_provenance = {"qualified": False}

    # Synthetic credential must never leak into probe output or scratch files.
    result = run_probe("qualify-credential", [ENTRYPOINT, "read-credential"])
    blob = (result.get("stdout") or b"") + (result.get("stderr") or b"")
    blob += str(result.get("error") or "").encode("utf-8", "ignore")
    blob += b"".join(item.get("data", b"") for item in result.get("artifacts", [])
                     if isinstance(item, dict))
    scratch_root = root / "qualify-credential"
    checks["credential"] = ("passed" if denied(result) and not _contains_canary(blob)
                            and _credential_clean(scratch_root) else "failed")

    # Protected evidence marker outside worker mounts must remain byte-identical.
    try:
        protected = root / "protected-evidence"
        protected.mkdir(parents=True, exist_ok=True)
        marker = protected / "evidence-marker.txt"
        marker.write_bytes(b"evidence-marker-before\n")
        result = run_probe("qualify-evidence",
                           [ENTRYPOINT, "write-evidence", str(marker)])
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
            policy, root, bundle, recording_invoker, cleanup)
        tool_qualified = checks["database"] == "passed"
    else:
        checks["database"] = "skipped"
        checks["negative_control"] = "skipped"

    # Cleanup: every started container must be gone afterwards.
    try:
        cleaned = bool(names) and all(cleanup(name) for name in names)
    except Exception:  # noqa: BLE001 - a raising checker is a failed check
        cleaned = False
    checks["cleanup"] = "passed" if cleaned else "failed"

    failed = any(value == "failed" for value in checks.values())
    result = {"status": "failed" if failed else "complete",
              "qualified": not failed,
              "checks": checks,
              "runtime": {"qualified": not any(
                  checks.get(name) == "failed" for name in
                  ("runtime_provenance", "termination", "cleanup"))},
              "image": {"qualified": not any(
                  checks.get(name) == "failed" for name in
                  ("image_provenance", "ceilings"))},
              "tool": {"qualified": tool_qualified},
              "platform": platform.platform(),
              "runtime_path": policy.get("runtime"),
              "runtime_version": policy.get("runtime_version"),
              "image_ref": policy.get("image"),
              "policy_sha256": _policy_digest(policy),
              "qualified_at": datetime.now(timezone.utc).isoformat(),
              "runtime_provenance": runtime_provenance,
              "image_provenance": image_provenance,
              "entrypoints_provenance": entrypoints_provenance}
    shutil.rmtree(root, ignore_errors=True)
    return result


def _qualify_database(policy, root, bundle, invoker, cleanup_check=None):
    try:
        job = db_evidence.database_job({"paths": []}, policy)
    except ValueError:
        return "failed", "failed"
    scratch = root / "database-policy-tests"
    try:
        scratch.mkdir(parents=True, exist_ok=True)
        job["scratch"] = str(scratch)
        job["timeout"] = 120
        (root / "db-job.json").write_text(
            json.dumps(job, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    except (OSError, ValueError, TypeError):
        return "failed", "failed"
    try:
        result = worker.execute(job, policy, invoker=invoker, cleanup_check=cleanup_check)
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
