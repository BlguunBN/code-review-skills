#!/usr/bin/env python3
"""Reporting and leaf commands extracted from review.py (RG-007):
response envelope, doctor/status/init/findings/report commands."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
from review_findings import (
    PARSERS, SEVERITY_ORDER, STATE_RANK, dedupe, extract_coverage_paths, extract_coverage_records, generic_findings,
    generic_parse, occurrence_id, load_json, make_finding, map_severity, merge_finding, parse_deepsec, parse_gitleaks,
    parse_openqodex, parse_osv, parse_semgrep, parse_zizmor, relpath, sha256_file, union_occurrences, write_json,
)
import store
from runners import preflight
from store import SUPPORTED_VERSIONS, TOOL_SPECS, load_config, load_json, require, say, write_json
def build_envelope(command, run_dir, extra=None, verified=False):
    env = {"schema_version": 1, "command": command, "run_id": None, "snapshot_id": None,
           "plan_id": None, "mode": None, "risk": None, "verdict": None,
           "execution_status": "unknown", "required_checks": [], "completed_checks": [],
           "missing_checks": [], "findings": 0, "finding_count": 0, "readiness": "unknown", "coverage_gaps": [],
           "evidence_references": [],
           "limitations": ["consistency-only unless strict attestation is supplied and verified",
                           "candidate-controlled executions are not trusted evidence"],
           "next_actions": []}
    if run_dir:
        run_dir = Path(run_dir)
        env["run_id"] = run_dir.name or None
        plan = load_json(run_dir / "plan.json") if (run_dir / "plan.json").is_file() else {}
        report = load_json(run_dir / "report.json") if (run_dir / "report.json").is_file() else {}
        state = load_json(run_dir / "state.json") if (run_dir / "state.json").is_file() else {}
        env["snapshot_id"] = plan.get("snapshot_id")
        env["plan_id"] = plan.get("plan_id")
        env["mode"] = plan.get("mode")
        env["risk"] = plan.get("risk")
        env["verdict"] = report.get("verdict") or (state.get("last_readiness") or {}).get("verdict")
        env["required_checks"] = plan.get("required_checks", [])
        steps = state.get("steps", {})
        env["completed_checks"] = sorted(k for k, v in steps.items() if v.get("outcome") != "error")
        env["missing_checks"] = [c for c in env["required_checks"]
                                 if c not in steps or steps[c].get("outcome") == "error"]
        env["findings"] = len(report.get("findings", []))
        env["coverage_gaps"] = (state.get("last_readiness") or {}).get("gaps", [])
        env["finding_count"] = env["findings"]
        if env["verdict"] == "PASS" and verified:
            env["readiness"] = "verified_pass"
        elif env["verdict"] == "PASS" and plan.get("strict"):
            env["readiness"] = "pending_attestation"
        elif env["verdict"] == "PASS":
            env["readiness"] = "consistency_pass"
        elif env["verdict"] == "FAIL":
            env["readiness"] = "failed"
        elif env["verdict"] == "INCOMPLETE":
            env["readiness"] = "incomplete"
        env["evidence_references"] = sorted({a["reference"] for v in steps.values()
                                             for a in v.get("artifacts", [])})
        env["execution_status"] = "complete" if report else "partial" if steps else "unknown"
        if env["verdict"] == "PASS":
            env["next_actions"] = ["no action required; merging still needs human approval"]
        elif env["verdict"] == "FAIL":
            env["next_actions"] = ["fix confirmed blockers, then rerun review"]
        elif env["verdict"] == "INCOMPLETE":
            env["next_actions"] = ["complete missing checks or reviews, triage findings, rerun"]
        else:
            env["next_actions"] = ["run review to produce a report"]
    if extra:
        env.update(extra)
    return env


def _config_for(args):
    config_path = getattr(args, "config", None)
    repo_candidate = Path(getattr(args, "repo", ".") or ".").resolve()
    candidate = False
    if not config_path and (repo_candidate / "reviewgate.json").is_file():
        config_path = str(repo_candidate / "reviewgate.json")
        candidate = True
    config, repo = load_config(config_path)
    if candidate and os.environ.get("REVIEWGATE_ALLOW_CANDIDATE_CONFIG") != "1":
        # Candidate-controlled config must never pin executables that
        # diagnostic commands (doctor, preflight) would probe and run.
        config = dict(config)
        config.pop("executables", None)
    return config, repo


def _v5_readiness(config):
    v5 = config.get("v5") if isinstance(config, dict) else None
    matrix = {"enabled": bool(isinstance(v5, dict) and v5.get("enabled")),
              "preview_ready": False,
              "graph": {"qualified_versions": [], "disabled_versions": []},
              "worker": {"policy_valid": None, "qualified": False},
              "states": ["HOSTILE_QUALIFICATION_PENDING", "QUALITY_NOT_ESTABLISHED"],
              "release_qualified": False}
    try:
        import oq_graph
        for version, contract in sorted(oq_graph.CONTRACTS.items()):
            (matrix["graph"]["qualified_versions"] if contract.get("enabled")
             else matrix["graph"]["disabled_versions"]).append(version)
    except (ImportError, AttributeError):
        pass
    if isinstance(config, dict) and isinstance(config.get("worker"), dict):
        try:
            import worker
            policy = worker.policy_from_config(config)
            worker.validate_policy(policy)
            matrix["worker"]["policy_valid"] = True
        except (ImportError, AttributeError, ValueError, KeyError, TypeError):
            matrix["worker"]["policy_valid"] = False
    return matrix


def do_doctor(args):
    config, _ = _config_for(args)
    found = preflight(config)
    v5_readiness = _v5_readiness(config)
    tools = found["tools"]
    missing = [name for name, info in tools.items() if name != "git" and not info.get("available")]
    say(f"python {found['python']} on {found['platform']}")
    say(f"v5 enabled={v5_readiness['enabled']} graph_qualified="
        f"{','.join(v5_readiness['graph']['qualified_versions']) or 'none'} "
        f"worker_policy_valid={v5_readiness['worker']['policy_valid']} "
        f"states={','.join(v5_readiness['states'])}")
    git_info = tools.get("git") or {}
    say(f"git {'available ' + str(git_info.get('version')) if git_info.get('available') else 'MISSING'}")
    for name, info in sorted(tools.items()):
        if name == "git":
            continue
        state = "available" if info.get("available") else "missing"
        compat = info.get("compatible")
        say(f"{name}: {state} version={info.get('version')} compatible={compat} supported>={info.get('supported')}")
    if missing:
        say("missing tools: " + ", ".join(sorted(missing)))
        say("install them manually or pin executables in the operator config; doctor never installs software")
    if store.QUIET:
        summary = {name: {"available": info.get("available"), "version": info.get("version"),
                          "compatible": info.get("compatible"), "supported": info.get("supported")}
                   for name, info in tools.items()}
        print(json.dumps(build_envelope("doctor", None,
                                        {"execution_status": "complete", "tools": summary,
                                         "missing_checks": sorted(missing),
                                         "v5_readiness": v5_readiness}), indent=2))
        store.ENVELOPE_DONE = True
    return 0


def do_status(args):
    run_dir = Path(args.run_dir).resolve()
    state_path = run_dir / "state.json"
    if not state_path.is_file():
        print(f"status: no run state in {run_dir}", file=sys.stderr)
        return 2
    state = load_json(state_path)
    plan = load_json(run_dir / "plan.json") if (run_dir / "plan.json").is_file() else {}
    say(f"run {run_dir.name}: mode={plan.get('mode')} risk={plan.get('risk')} plan={plan.get('plan_id')}")
    for key, step in sorted(state.get("steps", {}).items()):
        say(f"  {key}: outcome={step.get('outcome')} exit={step.get('exit_code')} {step.get('status_note', '')}")
    say(f"ingested reviews: {len(state.get('reviews_ingested', []))}")
    return 0


def do_init(args):
    repo = Path(args.repo).resolve()
    target = repo / "reviewgate.json"
    if target.is_file() and not getattr(args, "force", False):
        print(f"review: {target} already exists; refusing to overwrite (use --force)", file=sys.stderr)
        return 2
    extensions, total = {}, 0
    skip = {".git", "node_modules", "__pycache__", ".venv"}
    for path in repo.rglob("*"):
        if any(part in skip for part in path.parts):
            continue
        if path.is_file():
            total += 1
            if total > 20000:
                break
            extensions[path.suffix.lower() or "(none)"] = extensions.get(path.suffix.lower() or "(none)", 0) + 1
    detected_files = [name for name in ("package.json", "pyproject.toml", "requirements.txt", "go.mod",
                                        "Cargo.toml", "pom.xml", "Makefile", "reviewgate.json")
                      if (repo / name).is_file()]
    config = {"version": 1, "proposed": True, "trusted": False,
              "detected": {"files_scanned": total,
                           "top_extensions": dict(sorted(extensions.items(), key=lambda kv: -kv[1])[:10]),
                           "project_files": detected_files,
                           "workflows": (repo / ".github" / "workflows").is_dir(),
                           "supabase": (repo / "supabase").is_dir()},
              "required_checks": [], "commands": {}, "budgets": {"max_ai_reviews": 2}}
    write_json(target, config)
    say(f"wrote proposed config {target} (not trusted until an operator approves it)")
    return 0


def do_findings(args):
    run_dir = Path(args.run_dir).resolve()
    report_path = run_dir / "report.json"
    require(report_path.is_file(), f"no report in {run_dir}; run review first")
    report = load_json(report_path)
    shown = 0
    for finding in report.get("findings", []):
        if getattr(args, "severity", None) and finding.get("severity") != args.severity:
            continue
        if getattr(args, "state", None) and finding.get("state") != args.state:
            continue
        if getattr(args, "category", None) and finding.get("category") != args.category:
            continue
        shown += 1
        occ_note = ""
        occ_states = [o.get("state") for o in finding.get("occurrences", []) if o.get("state")]
        if occ_states:
            occ_note = f" occurrences={','.join(occ_states)}"
        say(f"{finding['fingerprint'][:12]} {finding.get('severity')}/{finding.get('category')} "
            f"{finding.get('state')} {finding.get('path')}:{finding.get('line')} {finding.get('title')}{occ_note}")
    say(f"{shown} finding(s) shown")
    return 0


_SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning",
                 "low": "note", "info": "note"}


def _sarif_uri(path):
    if not isinstance(path, str) or not path or "\\" in path or path.startswith("/"):
        return "unknown"
    if re.match(r"^[A-Za-z]:", path):
        return "unknown"
    parts = path.split("/")
    if any(part in ("", "..") for part in parts):
        return "unknown"
    return path


def sarif_report(report, plan=None):
    """Serialize report findings to deterministic SARIF 2.1.0 (no raw evidence)."""
    report = report if isinstance(report, dict) else {}
    plan = plan if isinstance(plan, dict) else {}
    findings = report.get("findings") if isinstance(report.get("findings"), list) else []
    rules = {}
    results = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        rule_id = str(finding.get("rule") or finding.get("category") or "reviewgate-finding")
        path = finding.get("path")
        line = finding.get("line")
        path = _sarif_uri(path)
        if type(line) is not int or line < 1:
            line = 1
        severity = finding.get("severity")
        level = _SARIF_LEVELS.get(severity if isinstance(severity, str) else "", "warning")
        rules.setdefault(rule_id, {
            "id": rule_id,
            "name": rule_id,
            "shortDescription": {"text": str(finding.get("category") or "review finding")},
        })
        message = str(finding.get("title") or finding.get("summary") or rule_id)
        result = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": message},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": path},
                "region": {"startLine": line}}}],
            "properties": {
                "category": finding.get("category"),
                "state": finding.get("state"),
                "fingerprint": finding.get("fingerprint"),
            },
        }
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ReviewGate", "rules": [rules[key] for key in sorted(rules)]}},
            "results": results,
            "properties": {
                "verdict": report.get("verdict"),
                "plan_id": plan.get("plan_id"),
                "snapshot_id": plan.get("snapshot_id"),
            },
        }],
    }


def do_report(args):
    run_dir = Path(args.run_dir).resolve()
    report_path = run_dir / "report.json"
    require(report_path.is_file(), f"no report in {run_dir}; run review first")
    report = load_json(report_path)
    plan = load_json(run_dir / "plan.json") if (run_dir / "plan.json").is_file() else {}
    state = load_json(run_dir / "state.json") if (run_dir / "state.json").is_file() else {}
    if getattr(args, "format", "md") == "sarif":
        text = json.dumps(sarif_report(report, plan), indent=2, sort_keys=True) + "\n"
        if getattr(args, "out", None):
            Path(args.out).write_text(text, encoding="utf-8", newline="\n")
            say(str(args.out))
        else:
            say(text.rstrip())
        return 0
    if getattr(args, "format", "md") == "json":
        say(json.dumps(report, indent=2))
        return 0
    readiness = state.get("last_readiness") or {}
    lines = [f"# Review report", "", f"Verdict: {report.get('verdict')}  Mode: {plan.get('mode')}  Risk: {plan.get('risk')}",
             f"Snapshot: `{plan.get('snapshot_id')}`  Plan: `{plan.get('plan_id')}`", ""]
    lines.append("Blockers:")
    lines += [f"- {item}" for item in readiness.get("blockers", [])] or ["- none"]
    lines.append("")
    lines.append("Gaps:")
    lines += [f"- {item}" for item in readiness.get("gaps", [])] or ["- none"]
    lines.append("")
    lines.append(f"Findings ({len(report.get('findings', []))}):")
    for finding in report.get("findings", []):
        lines.append(f"- [{finding.get('severity')}/{finding.get('category')}/{finding.get('state')}] "
                     f"{finding.get('title')} ({finding.get('path')}:{finding.get('line')})")
    text = "\n".join(lines) + "\n"
    if getattr(args, "out", None):
        Path(args.out).write_text(text, encoding="utf-8", newline="\n")
        say(str(args.out))
    else:
        say(text.rstrip())
    return 0
