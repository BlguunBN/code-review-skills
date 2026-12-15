#!/usr/bin/env python3
"""Unified risk-adaptive review CLI (V3). Requires Python 3.11 and Git.

Wraps the V2.1 verifier: planning and strict verification stay in
verify-report.py. This CLI adds tool discovery, deterministic scanner
adapters, finding normalization, resumable run state, review handoffs, and
report assembly. It never uploads source, creates attestations, merges, or
deploys. Deepsec runs only with an operator-configured command and an
explicit --authorize-deepsec flag.
"""

import argparse
import concurrent.futures
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
VERIFIER = HERE / "verify-report.py"
VERIFIER_SPEC = importlib.util.spec_from_file_location("gate_verifier", VERIFIER)
gate = importlib.util.module_from_spec(VERIFIER_SPEC)
VERIFIER_SPEC.loader.exec_module(gate)

import review_findings as _findings
import review_workspace as _workspace

from review_findings import (  # noqa: E402,F401  re-exported for attest-report.py
    PARSERS, SEVERITY_ORDER, STATE_RANK, dedupe, extract_coverage_paths, extract_coverage_records, generic_findings,
    generic_parse, occurrence_id,
    load_json, make_finding, map_severity, merge_finding, parse_deepsec, parse_gitleaks,
    parse_openqodex, parse_osv, parse_semgrep, parse_zizmor, relpath, sha256_file, union_occurrences, write_json,
)

import execution_policy
import worker
import store
import reporting
import runners
from runners import do_plan, do_run, plan_args, preflight, verifier_call, version_compatible  # noqa: E402,F401 re-exported for attest-report.py
from store import CHECK_TO_TOOL, assemble, do_handoff, do_ingest, do_triage, require, ruleset_sha256s, say  # noqa: E402,F401 re-exported for tests/attest
from reporting import (_config_for, build_envelope, do_doctor, do_findings, do_init,
                       do_report, do_status)


def add_plan_arguments(parser):
    parser.add_argument("--repo", default=".")
    parser.add_argument("--scope", choices=gate.SCOPE, default="working")
    parser.add_argument("--base")
    parser.add_argument("--candidate", default="HEAD")
    parser.add_argument("--profile")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--policy-sha256")
    parser.add_argument("--min-risk", choices=gate.RISKS, default="low")
    parser.add_argument("--surface", choices=gate.SURFACES, action="append", default=[])
    parser.add_argument("--architecture", action="store_true")


def _apply_mode_floor(args):
    floor = {"fast": "low", "standard": "standard", "deep": "high"}.get(getattr(args, "mode", None))
    if floor and gate.RISKS.index(floor) > gate.RISKS.index(args.min_risk):
        args.min_risk = floor


def dispatch(args):
    command = args.command
    if command == "preflight":
        config, _ = _config_for(args)
        v5 = config.get("v5") if isinstance(config, dict) else None
        if isinstance(v5, dict) and v5.get("execution") == "restricted":
            found = runners.pinned_preflight(config, worker.policy_from_config(config))
        else:
            found = preflight(config)
        if store.QUIET:
            summary = {name: {"available": info.get("available"), "version": info.get("version"),
                              "compatible": info.get("compatible"), "supported": info.get("supported")}
                       for name, info in found["tools"].items()}
            print(json.dumps(build_envelope("preflight", None,
                                            {"execution_status": "complete", "tools": summary}), indent=2))
            store.ENVELOPE_DONE = True
        else:
            print(json.dumps(found, indent=2))
        return 0
    if command == "plan":
        plan, code = do_plan(args, Path(args.run_dir) if getattr(args, "run_dir", None) else None)
        if plan is not None and not store.QUIET:
            print(json.dumps(plan, indent=2))
        return code
    if command == "doctor":
        return do_doctor(args)
    if command == "status":
        return do_status(args)
    if command == "init":
        return do_init(args)
    if command == "findings":
        return do_findings(args)
    if command == "report":
        return do_report(args)
    if command == "review":
        _apply_mode_floor(args)
        return do_run(args)
    if command in ("run", "resume"):
        return do_run(args)
    if command == "pre-pr":
        args.strict = True
        code = do_run(args)
        if code != 0:
            return code
        if not getattr(args, "attestation", None):
            say("pre-pr: review complete but attestation pending; strict PASS not granted")
            return 1
        attestation_sha = getattr(args, "attestation_sha256", None)
        if not attestation_sha:
            print("pre-pr: --attestation-sha256 pin required; refusing to self-pin the attestation file",
                  file=sys.stderr)
            return 2
        argv = [sys.executable, str(VERIFIER), "verify", "--repo", str(args.repo), *plan_args(args),
                str(Path(args.run_dir) / "report.json"), "--attestation", str(args.attestation),
                "--attestation-sha256", attestation_sha]
        if getattr(args, "registry", None):
            argv += ["--registry", str(args.registry)]
        if getattr(args, "registry_sha256", None):
            argv += ["--registry-sha256", args.registry_sha256]
        require_hmac = bool(getattr(args, "require_attestation_hmac", False))
        if not require_hmac:
            try:
                require_hmac = bool(json.loads(Path(args.attestation).read_text(encoding="utf-8")).get("provenance_hmac"))
            except (OSError, ValueError):
                require_hmac = False
        if require_hmac:
            argv += ["--require-attestation-hmac"]
        if getattr(args, "attestation_key_env", None):
            argv += ["--attestation-key-env", args.attestation_key_env]
        env = execution_policy.child_env(
            os.environ, execution_policy.default_scratch(), passthrough=("FAKE_GIT_",))
        key_name = getattr(args, "attestation_key_env", None) or "GATE_ATTESTATION_KEY"
        if key_name and key_name in os.environ:
            env[key_name] = os.environ[key_name]
        result = subprocess.run(argv, capture_output=True, text=True, env=env)
        print(result.stderr, end="", file=sys.stderr)
        if result.returncode == 0:
            store.VERIFIED_THIS_RUN = True
        return result.returncode
    if command == "audit":
        if not getattr(args, "base", None):
            result = subprocess.run(["git", "-C", str(args.repo), "rev-list", "--max-parents=0", "HEAD"],
                                    capture_output=True, text=True)
            require(result.returncode == 0 and result.stdout.strip(), "cannot resolve root commit for audit base")
            args.base = result.stdout.strip().splitlines()[0]
        args.scope = "committed"
        return do_run(args)
    if command == "assemble":
        _report, readiness = assemble(Path(args.run_dir), args.registry)
        say(json.dumps(readiness, indent=2))
        return 0 if readiness["verdict"] == "PASS" else 1
    if command == "ingest-review":
        return do_ingest(args)
    if command == "triage":
        return do_triage(args)
    if command == "handoff":
        return do_handoff(args)
    if command == "history":
        import history as _history
        repo_id = args.repo_id.strip() if isinstance(args.repo_id, str) else args.repo_id
        if args.index_run:
            _history.index_run(Path(args.db), Path(args.index_run), args.repo_id)
        if getattr(args, "metrics", False):
            say(json.dumps(_history.metrics_summary(Path(args.db), repo_id), indent=2))
        else:
            say(json.dumps(_history.recent(Path(args.db), repo_id, args.limit), indent=2))
        return 0
    if command == "verify":
        argv = [sys.executable, str(VERIFIER), "verify", "--repo", str(args.repo), *plan_args(args),
                str(Path(args.run_dir) / "report.json")]
        if args.registry:
            argv += ["--registry", str(args.registry)]
        if args.registry_sha256:
            argv += ["--registry-sha256", args.registry_sha256]
        if args.attestation:
            argv += ["--attestation", str(args.attestation)]
        if args.attestation_sha256:
            argv += ["--attestation-sha256", args.attestation_sha256]
        if getattr(args, "require_attestation_hmac", False):
            argv += ["--require-attestation-hmac"]
        if getattr(args, "attestation_key_env", None):
            argv += ["--attestation-key-env", args.attestation_key_env]
        env = execution_policy.child_env(
            os.environ, execution_policy.default_scratch(), passthrough=("FAKE_GIT_",))
        key_name = getattr(args, "attestation_key_env", None) or "GATE_ATTESTATION_KEY"
        if key_name and key_name in os.environ:
            env[key_name] = os.environ[key_name]
        result = subprocess.run(argv, capture_output=True, text=True, env=env)
        if store.QUIET:
            verdict = None
            try:
                verdict = json.loads(result.stdout).get("verdict")
            except (ValueError, AttributeError):
                pass
            status = "verified" if result.returncode == 0 else "invalid" if result.returncode == 2 else "valid"
            print(result.stderr, end="", file=sys.stderr)
            print(json.dumps(build_envelope("verify", args.run_dir,
                                            {"verdict": verdict, "execution_status": status}), indent=2))
        else:
            print(result.stdout, end="")
            print(result.stderr, end="", file=sys.stderr)
        return result.returncode
    return 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    pre = commands.add_parser("preflight")
    pre.add_argument("--config")
    pre.add_argument("--repo", default=".")
    pre.add_argument("--json", action="store_true")
    plan_cmd = commands.add_parser("plan")
    add_plan_arguments(plan_cmd)
    plan_cmd.add_argument("--run-dir")
    plan_cmd.add_argument("--json", action="store_true")
    run_cmd = commands.add_parser("run")
    add_plan_arguments(run_cmd)
    run_cmd.add_argument("--run-dir", required=True)
    run_cmd.add_argument("--config")
    run_cmd.add_argument("--config-sha256")
    run_cmd.add_argument("--authorize-deepsec", action="store_true")
    run_cmd.add_argument("--registry")
    run_cmd.add_argument("--json", action="store_true")
    for alias in ("review", "resume", "pre-pr", "audit"):
        sub = commands.add_parser(alias)
        add_plan_arguments(sub)
        sub.add_argument("--run-dir", required=True)
        sub.add_argument("--config")
        sub.add_argument("--config-sha256")
        sub.add_argument("--authorize-deepsec", action="store_true")
        sub.add_argument("--registry")
        sub.add_argument("--json", action="store_true")
        if alias == "review":
            sub.add_argument("--mode", choices=("fast", "standard", "deep"))
        if alias == "pre-pr":
            sub.add_argument("--attestation")
            sub.add_argument("--attestation-sha256")
            sub.add_argument("--require-attestation-hmac", action="store_true")
            sub.add_argument("--attestation-key-env")
    asm = commands.add_parser("assemble")
    asm.add_argument("--run-dir", required=True)
    asm.add_argument("--registry")
    asm.add_argument("--json", action="store_true")
    ing = commands.add_parser("ingest-review")
    ing.add_argument("--run-dir", required=True)
    ing.add_argument("--file", required=True)
    ing.add_argument("--reviewer", required=True)
    ing.add_argument("--role", choices=("primary", "independent"), required=True)
    ing.add_argument("--repo", default=".")
    ing.add_argument("--registry")
    ing.add_argument("--json", action="store_true")
    tri = commands.add_parser("triage")
    tri.add_argument("--run-dir", required=True)
    tri.add_argument("--fingerprint", required=True)
    tri.add_argument("--state", choices=("confirmed", "refuted", "unverified", "resolved"), required=True)
    tri.add_argument("--reason", required=True)
    tri.add_argument("--occurrence")
    tri.add_argument("--registry")
    tri.add_argument("--json", action="store_true")
    hand = commands.add_parser("handoff")
    hand.add_argument("--run-dir", required=True)
    hand.add_argument("--kind", choices=("primary", "tob", "openqodex", "deepsec"), required=True)
    hand.add_argument("--config")
    hand.add_argument("--json", action="store_true")
    ver = commands.add_parser("verify")
    add_plan_arguments(ver)
    ver.add_argument("--run-dir", required=True)
    ver.add_argument("--registry")
    ver.add_argument("--registry-sha256")
    ver.add_argument("--attestation")
    ver.add_argument("--attestation-sha256")
    ver.add_argument("--require-attestation-hmac", action="store_true")
    ver.add_argument("--attestation-key-env")
    ver.add_argument("--json", action="store_true")
    doc = commands.add_parser("doctor")
    doc.add_argument("--config")
    doc.add_argument("--repo", default=".")
    doc.add_argument("--json", action="store_true")
    sta = commands.add_parser("status")
    sta.add_argument("--run-dir", required=True)
    sta.add_argument("--json", action="store_true")
    ini = commands.add_parser("init")
    ini.add_argument("--repo", default=".")
    ini.add_argument("--force", action="store_true")
    ini.add_argument("--json", action="store_true")
    fin = commands.add_parser("findings")
    fin.add_argument("--run-dir", required=True)
    fin.add_argument("--severity")
    fin.add_argument("--state")
    fin.add_argument("--category")
    fin.add_argument("--json", action="store_true")
    rep_cmd = commands.add_parser("report")
    rep_cmd.add_argument("--run-dir", required=True)
    rep_cmd.add_argument("--format", choices=("md", "json", "sarif"), default="md")
    rep_cmd.add_argument("--out")
    rep_cmd.add_argument("--json", action="store_true")
    hist = commands.add_parser("history")
    hist.add_argument("--db", required=True)
    hist.add_argument("--repo-id", required=True)
    hist.add_argument("--index-run")
    hist.add_argument("--limit", type=int, default=20)
    hist.add_argument("--metrics", action="store_true")
    args = parser.parse_args()
    store.QUIET = bool(getattr(args, "json", False))
    store.ENVELOPE_DONE = False
    store.VERIFIED_THIS_RUN = False
    _LOCKED = {"plan", "review", "run", "resume", "pre-pr", "audit",
               "assemble", "ingest-review", "triage", "handoff"}
    try:
        if args.command in _LOCKED and getattr(args, "run_dir", None):
            import run_guard
            _run_dir = Path(args.run_dir)
            with run_guard.exclusive(_run_dir):
                if args.command != "handoff":
                    run_guard.invalidate_final(_run_dir)
                rc = dispatch(args)
        else:
            rc = dispatch(args)
    except (ValueError, OSError, json.JSONDecodeError, sqlite3.Error) as error:
        if store.QUIET:
            print(json.dumps(build_envelope(args.command, getattr(args, "run_dir", None),
                                            {"execution_status": "invalid",
                                             "limitations": [str(error)]}), indent=2))
        else:
            print(f"review: {error}", file=sys.stderr)
        return 2
    if store.QUIET and not store.ENVELOPE_DONE and args.command != "verify":
        print(json.dumps(build_envelope(args.command, getattr(args, "run_dir", None),
                                        verified=store.VERIFIED_THIS_RUN), indent=2))
    return rc


if __name__ == "__main__":
    sys.exit(main())
