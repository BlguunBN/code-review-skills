#!/usr/bin/env python3
"""Scanner execution extracted from review.py (RG-007): step binding,
scanner argv construction, disposable copies, step reuse."""
import concurrent.futures

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import stat
import time
import uuid
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
from review_findings import (
    PARSERS, SEVERITY_ORDER, STATE_RANK, dedupe, extract_coverage_paths, extract_coverage_records, generic_findings,
    generic_parse, occurrence_id, load_json, make_finding, map_severity, merge_finding, parse_deepsec, parse_gitleaks,
    parse_openqodex, parse_osv, parse_semgrep, parse_zizmor, relpath, sha256_file, union_occurrences, write_json,
)
import db_evidence
import execution_policy
import receipts
import worker
import review_workspace as _workspace
from runners import executable_prefix, run_process
from store import CHECK_TO_TOOL, TOOL_SPECS, require, say
class Step:
    def __init__(self, check_id, tool, version):
        self.data = {"id": check_id, "tool": tool, "tool_version": version or "unknown", "outcome": "error",
                     "exit_code": None, "status_note": "", "findings": [], "raw_count": 0, "merged": 0,
                     "artifacts": [], "seconds": 0.0}


def store_step(step, run_dir, raw_files):
    artifacts = []
    for path in raw_files:
        if Path(path).is_file():
            artifacts.append({"reference": Path(path).relative_to(run_dir).as_posix(), "sha256": sha256_file(path)})
    step.data["artifacts"] = artifacts
    return step.data


def executable_identity(parts):
    digest = hashlib.sha256()
    resolved = []
    for part in parts or []:
        candidate = str(part)
        found = Path(candidate) if Path(candidate).is_file() else shutil.which(candidate)
        if found and Path(found).is_file():
            resolved.append(str(Path(found)))
            digest.update(Path(found).read_bytes())
        else:
            resolved.append(candidate)
            digest.update(candidate.encode())
    return resolved, digest.hexdigest()


def _bound_inputs(tool, tool_version, identity, ctx):
    """Single constructor for step input binding (bind + reuse must agree)."""
    plan = ctx.get("plan") or {}
    return {"plan_id": plan.get("plan_id"), "snapshot": plan.get("snapshot"), "tool": tool,
            "tool_version": tool_version, "executable_sha256": identity,
            "config_sha256": ctx.get("config_sha256"), "implementation_sha256": ctx.get("implementation_sha256"),
            "ruleset_sha256": (ctx.get("ruleset_sha256s") or {}).get(tool),
            "policy_id": plan.get("policy_id"), "packet_sha256": ctx.get("packet_sha256"),
            "v5_role": (ctx.get("v5_binding") or {}).get("role"), "v5_model": (ctx.get("v5_binding") or {}).get("model"),
            "v5_model_revision": (ctx.get("v5_binding") or {}).get("model_revision"),
            "v5_prompt_sha256": (ctx.get("v5_binding") or {}).get("prompt_sha256"),
            "v5_approval_id": (ctx.get("v5_binding") or {}).get("approval_id"),
            "v5_provider": (ctx.get("v5_binding") or {}).get("provider"),
            "v5_session_id": (ctx.get("v5_binding") or {}).get("session_id"),
            "v5_command_sha256": (ctx.get("v5_binding") or {}).get("command_sha256")}


def bind_step(step, executable, ctx):
    plan = ctx.get("plan") or {}
    step.data["plan_id"] = plan.get("plan_id")
    step.data["snapshot_id"] = plan.get("snapshot_id")
    step.data["config_sha256"] = ctx.get("config_sha256")
    step.data["implementation_sha256"] = ctx.get("implementation_sha256")
    step.data["policy_id"] = plan.get("policy_id")
    step.data["packet_sha256"] = ctx.get("packet_sha256")
    _binding = {k: v for k, v in (ctx.get("v5_binding") or {}).items() if v}
    if _binding:
        step.data["v5_binding"] = _binding
    if isinstance(executable, (list, tuple)):
        parts = [str(part) for part in executable]
    else:
        parts = [str(executable or step.data["tool"])]
    script_parts = []
    for part in parts[1:]:
        operand = part.split("=", 1)[1] if part.startswith("-") and "=" in part else part
        if Path(operand).is_file() and Path(operand).suffix.lower() in (".py", ".js", ".sh", ".cmd", ".bat", ".ps1"):
            script_parts.append(operand)
            break
    parts = parts[:1] + script_parts
    resolved, identity = executable_identity(parts)
    step.data["executable_parts"] = resolved
    step.data["executable_sha256"] = identity
    bound = _bound_inputs(step.data["tool"], step.data["tool_version"], identity, ctx)
    step.data["inputs_sha256"] = hashlib.sha256(
        json.dumps(bound, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()
    return step


def expected_inputs_sha256(step, ctx):
    plan = ctx.get("plan") or {}
    fresh_prefix = executable_prefix(step["tool"], ctx.get("config") or {})
    parts = list(fresh_prefix) if fresh_prefix else (step.get("executable_parts") or [step["tool"]])
    _resolved, identity = executable_identity(parts)
    bound = _bound_inputs(step["tool"], ctx["versions"].get(step["tool"]) or "unknown", identity, ctx)
    return identity, hashlib.sha256(
        json.dumps(bound, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def _worker_job(job_id, argv, source, ctx, worker_policy, timeout):
    scratch_root = Path(ctx["run_dir"]) / "v5-scratch" / job_id
    scratch_root.mkdir(parents=True, exist_ok=True)
    tools = [str(argv[0])] if argv and Path(str(argv[0])).is_absolute() else []
    inside = tuple(str(p) for p in (source, ctx["run_dir"], ctx["raw_dir"]) if p)
    for part in argv:
        text = str(part)
        if Path(text).is_file() and text not in tools and not text.startswith(inside):
            tools.append(text)
    rewritten = []
    for part in argv:
        text = str(part)
        for host, guest in ((str(ctx["raw_dir"]), "/job/raw"), (str(source), "/candidate"),
                            (str(ctx["run_dir"]), "/job")):
            if host and host != "/":
                text = text.replace(host, guest)
        rewritten.append(text)
    try:
        budget = int(timeout)
    except (TypeError, ValueError):
        budget = worker.MAX_TIMEOUT
    return {"id": job_id, "kind": "execute",
            "bundle": worker_policy.get("bundle") or str(source),
            "tools": tools, "scratch": str(scratch_root),
            "command": rewritten,
            "timeout": max(1, min(budget, worker.MAX_TIMEOUT))}


def _copyback_tree(source_dir, dest_dir):
    """Copy worker scratch output back, refusing links and special files.

    Worker output is untrusted: a planted symlink could make the supervisor
    read host files (or hang forever on a FIFO). Every entry is lstat-checked
    before anything is copied.
    """
    source_dir = Path(source_dir)
    if source_dir.is_symlink() or source_dir.is_junction():
        raise ValueError("worker scratch root is a link")
    for entry in source_dir.rglob("*"):
        mode = entry.lstat().st_mode
        if entry.is_symlink() or entry.is_junction() or not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
            raise ValueError(f"worker scratch contains an unsafe entry: {entry.name}")
    shutil.copytree(source_dir, dest_dir, dirs_exist_ok=True)


def execute_scanner(check_id, tool_name, argv, parser, ctx):
    policy, applies = execution_policy.context_policy(ctx)
    if applies and not execution_policy.authorize(policy, "test"):
        step = Step(check_id, tool_name, ctx["versions"].get(tool_name))
        bind_step(step, list(argv) if argv else tool_name, ctx)
        step.data["status_note"] = "execution policy does not authorize scanner execution"
        log = ctx["raw_dir"] / f"{check_id}.log"
        log.write_text("execution policy does not authorize scanner execution\n", encoding="utf-8")
        return store_step(step, ctx["run_dir"], [log])
    source = ctx.get("source") or ctx["repo"]
    out_json = ctx["raw_dir"] / f"{check_id}.json"
    out_json.unlink(missing_ok=True)
    argv = [str(a).replace("{raw}", str(out_json)).replace("{repo}", str(source)).replace("{source}", str(source))
            for a in argv]
    worker_policy = ctx.get("worker")
    worker_scratch = None
    receipt_rec = None
    db_job = None
    db_rec = None
    if worker_policy is not None:
        job = None
        try:
            if check_id == "database-policy-tests":
                if [str(part) for part in argv] != ["supabase", "test", "db"]:
                    raise ValueError("custom database-policy-tests overrides are rejected in the restricted lane")
                db_job = db_evidence.database_job(ctx.get("plan") or {}, worker_policy)
                db_job["scratch"] = str(Path(ctx["run_dir"]) / "v5-scratch" / "database-policy-tests")
                Path(db_job["scratch"]).mkdir(parents=True, exist_ok=True)
                try:
                    db_job["timeout"] = max(1, min(int(ctx["timeout"]), worker.MAX_TIMEOUT))
                except (TypeError, ValueError):
                    db_job["timeout"] = worker.MAX_TIMEOUT
                job = db_job
                (Path(db_job["scratch"]) / "db-job.json").write_text(
                    json.dumps(db_job, sort_keys=True, separators=(",", ":")), encoding="utf-8")
            else:
                job = _worker_job(f"scan-{check_id}", argv, source, ctx, worker_policy, ctx["timeout"])
            worker_scratch = Path(job["scratch"])
            result = worker.execute(job, worker_policy)
        except (ValueError, OSError, TypeError) as error:
            result = {"exit_code": None, "stdout": b"", "stderr": b"", "seconds": 0.0,
                      "error": str(error)}
        if job is not None and not result["error"]:
            plan_doc = ctx.get("plan") or {}
            identity = {
                "id": job["id"], "plan_id": plan_doc.get("plan_id"),
                "snapshot_id": plan_doc.get("snapshot_id"),
                "policy_id": plan_doc.get("policy_id"),
                "tool": Path(argv[0]).name if argv else tool_name,
                "tool_version": ctx["versions"].get(tool_name),
                "image": worker_policy.get("image"),
                "context_sha256": ctx.get("packet_sha256"),
                "config_sha256": ctx.get("config_sha256"),
                "authority": "test", "reviewer": check_id,
            }
            try:
                finalized = receipts.finalize(ctx["run_dir"], identity, result)
                receipt_rec = {"reference": f"raw/jobs/{job['id']}/receipt.json",
                               "sha256": finalized["receipt_sha256"], "job_id": job["id"],
                               "plan_id": identity["plan_id"],
                               "snapshot_id": identity["snapshot_id"],
                               "policy_id": identity["policy_id"], "tool": identity["tool"],
                               "image": identity["image"],
                               "context_sha256": identity["context_sha256"],
                               "config_sha256": identity["config_sha256"]}
            except (ValueError, OSError) as error:
                result = dict(result, error=f"receipt finalization failed: {error}")
        if db_job is not None and not result["error"] and receipt_rec is not None:
            proof_matches = [a for a in finalized.get("artifacts", [])
                             if isinstance(a, dict) and a.get("kind") == "database-proof"]
            proof_artifact = proof_matches[0] if len(proof_matches) == 1 else None
            if len(proof_matches) > 1:
                result = dict(result, error="database proof missing or invalid: multiple database-proof artifacts")
            elif proof_artifact is None:
                result = dict(result, error="database proof missing or invalid: no database-proof artifact")
            else:
                try:
                    proof_bytes = (Path(ctx["run_dir"]) / proof_artifact["reference"]).read_bytes()
                    proof = json.loads(proof_bytes.decode("utf-8"))
                    db_evidence.verify_database(proof, db_job["expected"])
                except db_evidence.ProofError as error:
                    if error.kind in ("unauthorized", "misdeclared"):
                        rule = ("database-policy-unauthorized-access" if error.kind == "unauthorized"
                                else "database-policy-access-denied")
                        match = re.search(r"assertion outcome mismatch: (.+?) \(", str(error))
                        name = error.assertion or (match.group(1) if match else "database-policy")
                        log = ctx["raw_dir"] / f"{check_id}.log"
                        log.write_bytes(result["stdout"] + b"\n--- stderr ---\n" + result["stderr"])
                        step = Step(check_id, tool_name, ctx["versions"].get(tool_name))
                        bind_step(step, list(argv) if argv else tool_name, ctx)
                        step.data["execution_lane"] = "restricted-worker"
                        step.data["worker_image"] = worker_policy.get("image")
                        step.data["receipt"] = receipt_rec
                        step.data["database_proof_sha256"] = hashlib.sha256(proof_bytes).hexdigest()
                        step.data["database_proof_reference"] = proof_artifact["reference"]
                        step.data["database_expected"] = db_job["expected"]
                        step.data["outcome"] = "findings"
                        step.data["exit_code"] = result["exit_code"]
                        step.data["seconds"] = result["seconds"]
                        finding = make_finding(rule, "supabase/migrations", name, 1,
                                               title=f"Disposable database assertion violated: {name}",
                                               impact=("Cross-tenant or unauthenticated database access was allowed by policy." if rule == "database-policy-unauthorized-access" else "A database access that policy should allow was denied."),
                                               evidence=f"Disposable database proof assertion {name} violated its expected outcome.",
                                               remediation="Fix the row-level security policy or grants and re-run the disposable database proof.",
                                               severity="high", category="security",
                                               source="database-policy-tests")
                        finding["state"] = "confirmed"
                        step.data["findings"] = [finding]
                        step.data["raw_count"] = 1
                        step.data["merged"] = 0
                        return store_step(step, ctx["run_dir"], [log])
                    result = dict(result, error=f"database proof missing or invalid: {error}")
                except ValueError as error:
                    result = dict(result, error=f"database proof missing or invalid: {error}")
                except (OSError, UnicodeDecodeError, TypeError) as error:
                    result = dict(result, error=f"database proof missing or invalid: {error}")
                else:
                    db_rec = {"database_proof_sha256": hashlib.sha256(proof_bytes).hexdigest(),
                              "database_proof_reference": proof_artifact["reference"],
                              "database_expected": db_job["expected"]}
        if not result["error"] and worker_scratch is not None and (worker_scratch / "raw").is_dir():
            try:
                _copyback_tree(worker_scratch / "raw", ctx["raw_dir"])
            except (ValueError, OSError) as error:
                result = dict(result, error=str(error))
        if result["error"]:
            step = Step(check_id, tool_name, ctx["versions"].get(tool_name))
            bind_step(step, list(argv) if argv else tool_name, ctx)
            step.data["execution_lane"] = "restricted-worker"
            step.data["worker_image"] = worker_policy.get("image")
            if receipt_rec is not None:
                step.data["receipt"] = receipt_rec
            step.data["exit_code"] = result["exit_code"]
            step.data["seconds"] = result["seconds"]
            step.data["status_note"] = f"worker execution unavailable: {result['error']}"
            log = ctx["raw_dir"] / f"{check_id}.log"
            log.write_bytes(result["stdout"] + b"\n--- stderr ---\n" + result["stderr"])
            return store_step(step, ctx["run_dir"], [log])
    else:
        result = run_process(argv, source, ctx["timeout"], scratch=ctx.get("scratch_dir"))
    step = Step(check_id, tool_name, ctx["versions"].get(tool_name))
    bind_step(step, list(argv) if argv else tool_name, ctx)
    if worker_policy is not None:
        step.data["execution_lane"] = "restricted-worker"
        step.data["worker_image"] = worker_policy.get("image")
    if receipt_rec is not None:
        step.data["receipt"] = receipt_rec
    if db_rec is not None:
        step.data.update(db_rec)
    step.data["exit_code"] = result["exit_code"]
    step.data["seconds"] = result["seconds"]
    log = ctx["raw_dir"] / f"{check_id}.log"
    log.write_bytes(result["stdout"] + b"\n--- stderr ---\n" + result["stderr"])
    if result["error"] == "missing":
        step.data["status_note"] = f"{tool_name} executable not found"
        return store_step(step, ctx["run_dir"], [log])
    if result["error"] == "timeout":
        step.data["status_note"] = f"{tool_name} timed out after {ctx['timeout']}s"
        return store_step(step, ctx["run_dir"], [log])
    if ctx.get("verify_after") and ctx.get("canonical", True) and ctx.get("plan"):
        try:
            _workspace.verify_workspace(ctx["repo"], ctx["plan"], source)
        except ValueError as error:
            step.data["status_note"] = f"workspace integrity check failed after {tool_name}: {error}"
            return store_step(step, ctx["run_dir"], [log, out_json])
    findings = []
    if parser:
        data = None
        candidates = [out_json] if out_json.is_file() else []
        if not candidates:
            try:
                data = json.loads(result["stdout"].decode(errors="replace"))
            except (ValueError, UnicodeDecodeError):
                data = None
        else:
            try:
                data = load_json(out_json)
            except (ValueError, OSError):
                data = None
        if data is None:
            if tool_name == "osv-scanner" and result["exit_code"] == 128:
                step.data["status_note"] = "osv-scanner found no packages (exit 128)"
            elif result["exit_code"] not in (0, 1, 11, 12, 13, 14):
                step.data["status_note"] = f"{tool_name} exited {result['exit_code']} without parseable JSON"
            else:
                step.data["status_note"] = f"{tool_name} output was not parseable JSON"
            return store_step(step, ctx["run_dir"], [log, out_json])
        try:
            findings = parser(data, source)
        except ValueError as error:
            step.data["status_note"] = f"{tool_name} output failed schema validation: {error}"
            return store_step(step, ctx["run_dir"], [log, out_json])
    step.data["raw_count"] = len(findings)
    step.data["findings"] = dedupe(findings)
    step.data["merged"] = step.data["raw_count"] - len(step.data["findings"])
    if parser and tool_name == "semgrep" and result["exit_code"] not in (0, 1):
        step.data["status_note"] = f"semgrep exited {result['exit_code']}"
        step.data["findings"] = []
        return store_step(step, ctx["run_dir"], [log, out_json])
    if findings:
        step.data["outcome"] = "findings"
    elif result["exit_code"] == 0:
        step.data["outcome"] = "passed"
    elif parser and tool_name == "gitleaks" and result["exit_code"] == 1:
        step.data["outcome"] = "error"
        step.data["status_note"] = "gitleaks exited 1 but its JSON report had no findings"
    elif parser and tool_name == "zizmor" and result["exit_code"] in (11, 12, 13, 14):
        step.data["outcome"] = "findings" if findings else "error"
        if not findings:
            step.data["status_note"] = "zizmor reported findings by exit code but JSON had none"
    else:
        step.data["outcome"] = "failed"
    if tool_name == "supabase" and step.data.get("outcome") in ("passed", "findings") and db_rec is None:
        hook = ((ctx["config"].get("supabase") or {}).get("schema_identity_command"))
        if hook:
            hook_argv = [str(a).replace("{source}", str(source)).replace("{repo}", str(source))
                         .replace("{raw}", str(out_json)) for a in hook]
            if worker_policy is not None:
                try:
                    hook_job = _worker_job(f"hook-{check_id}", hook_argv, source, ctx,
                                           worker_policy, ctx["timeout"])
                    hook_result = worker.execute(hook_job, worker_policy)
                except (ValueError, OSError) as error:
                    hook_result = {"exit_code": None, "stdout": b"",
                                   "stderr": str(error).encode(), "seconds": 0.0, "error": str(error)}
            else:
                hook_result = run_process(hook_argv, source, ctx["timeout"], scratch=ctx.get("scratch_dir"))
            if hook_result["error"] or hook_result["exit_code"] != 0:
                step.data["outcome"] = "error"
                step.data["findings"] = []
                step.data["status_note"] = "supabase schema identity hook failed"
            else:
                digest = hashlib.sha256(hook_result["stdout"]).hexdigest()
                step.data["schema_identity_sha256"] = digest
                schema_file = ctx["raw_dir"] / f"{check_id}.schema.txt"
                schema_file.write_bytes(hook_result["stdout"])
                step.data["schema_artifact"] = schema_file.name
                expected = str((ctx["config"].get("supabase") or {}).get("expected_schema_sha256") or "")
                if expected:
                    step.data["expected_schema_sha256"] = expected
                    if digest != expected.lower():
                        step.data["outcome"] = "error"
                        step.data["findings"] = []
                        step.data["schema_identity_mismatch"] = True
                        step.data["status_note"] = ("supabase schema identity does not match the "
                                                   "operator expected_schema_sha256 pin")
        else:
            step.data["schema_identity"] = "unverified"
            step.data["status_note"] = (step.data.get("status_note") or "") + "; schema identity unverified"
    artifacts = [log, out_json]
    schema_path = ctx["raw_dir"] / f"{check_id}.schema.txt"
    if tool_name == "supabase" and schema_path.is_file():
        artifacts.append(schema_path)
    return store_step(step, ctx["run_dir"], artifacts)


def scanner_command(check_id, ctx):
    config, versions = ctx["config"], ctx["versions"]
    source = ctx.get("source") or ctx["repo"]
    if check_id in (config.get("commands") or {}):
        command = config["commands"][check_id]
        argv = command["argv"] if isinstance(command, dict) else command
        return check_id, argv, None
    if check_id == "secret-scan" and versions.get("gitleaks"):
        raw = ctx["raw_dir"] / "secret-scan.json"
        scope = ((ctx.get("plan") or {}).get("snapshot") or {}).get("scope")
        mode = "git" if scope == "committed" else "dir"
        rules = (config.get("gitleaks") or {}).get("config")
        rules = rules if isinstance(rules, str) and rules else None
        options = ["--config", str(Path(source) / rules)] if rules else []
        return "gitleaks", ["gitleaks", mode, str(source), *options, "--report-format", "json",
                            "--report-path", str(raw), "--redact=100"], parse_gitleaks
    if check_id == "dependency-scan" and versions.get("osv-scanner"):
        raw = ctx["raw_dir"] / "dependency-scan.json"
        return "osv-scanner", ["osv-scanner", "scan", "source", "-r", str(source),
                               "--format", "json", "--output-file", str(raw)], parse_osv
    if check_id == "static-source-analysis" and versions.get("semgrep"):
        conf = ((config.get("semgrep") or {}).get("config") or "")
        if not conf:
            return "semgrep", None, parse_semgrep
        conf_path = Path(conf)
        if not conf_path.is_absolute():
            conf_path = Path(source) / conf_path
        raw = ctx["raw_dir"] / "static-source-analysis.json"
        return "semgrep", ["semgrep", "scan", "--metrics=off", "--json-output", str(raw),
                           "--config", str(conf_path), str(source)], parse_semgrep
    if check_id == "workflow-analysis" and versions.get("zizmor"):
        workflows = Path(source) / ".github" / "workflows"
        target = str(workflows if workflows.is_dir() else source)
        return "zizmor", ["zizmor", target, "--format=json"], parse_zizmor
    if check_id == "database-lint" and versions.get("supabase"):
        return "supabase", ["supabase", "db", "lint", "--level", "warning", "--fail-on", "warning"], None
    if check_id == "database-policy-tests" and versions.get("supabase"):
        return "supabase", ["supabase", "test", "db"], None
    if check_id == "database-security-advisor" and versions.get("supabase"):
        supabase_cfg = config.get("supabase") or {}
        if not supabase_cfg.get("advisors_enabled"):
            return "supabase", None, None
        ref_path = Path(source) / "supabase" / ".temp" / "project-ref"
        if not ref_path.is_file() and not ctx.get("plan"):
            ref_path = Path(ctx["repo"]) / "supabase" / ".temp" / "project-ref"
        linked = ref_path.read_text(encoding="utf-8").strip() if ref_path.is_file() else ""
        if linked and linked in (supabase_cfg.get("forbidden_project_refs") or []):
            return "supabase", None, None
        return "supabase", ["supabase", "db", "advisors", "--type", "security"], None
    return None, None, None


def unavailable_step(check_id, reason, ctx):
    step = Step(check_id, check_id, None)
    bind_step(step, check_id, ctx)
    step.data["status_note"] = reason
    log = ctx["raw_dir"] / f"{check_id}.log"
    log.write_text(reason + "\n", encoding="utf-8")
    return store_step(step, ctx["run_dir"], [log])


def step_reusable(step, ctx):
    if not step or not step.get("artifacts"):
        return False
    if step.get("outcome") == "error":
        return False
    plan = ctx.get("plan") or {}
    if step.get("plan_id") != plan.get("plan_id") or step.get("snapshot_id") != plan.get("snapshot_id"):
        return False
    run_root = Path(ctx["run_dir"]).resolve()
    for artifact in step["artifacts"]:
        path = (run_root / artifact["reference"]).resolve()
        if run_root not in path.parents:
            return False
        if not path.is_file() or sha256_file(path) != artifact["sha256"]:
            return False
    parser = PARSERS.get(step.get("tool"))
    if parser is not None:
        source = ctx.get("source") or ctx["repo"]
        try:
            recomputed = []
            for artifact in step["artifacts"]:
                if artifact["reference"].endswith(".json"):
                    recomputed.extend(parser(load_json(run_root / artifact["reference"]), source))
        except (ValueError, OSError, KeyError):
            return False
        def _finding_key(item):
            return (item.get("fingerprint"), item.get("severity"), item.get("category"))
        if {_finding_key(item) for item in dedupe(recomputed)} != {_finding_key(item) for item in step.get("findings", [])}:
            return False
    current_version = ctx["versions"].get(step["tool"]) or "unknown"
    if step.get("tool_version") != current_version:
        return False
    if step.get("config_sha256") != ctx.get("config_sha256"):
        return False
    if step.get("implementation_sha256") != ctx.get("implementation_sha256"):
        return False
    identity, expected_inputs = expected_inputs_sha256(step, ctx)
    if step.get("executable_sha256") != identity or step.get("inputs_sha256") != expected_inputs:
        return False
    return True


def disposable_copy(ctx, name, *, strict=False):
    jobs = (ctx["run_dir"] / "jobs").resolve()
    jobs.mkdir(parents=True, exist_ok=True)
    target = jobs / name
    if target.exists():
        shutil.rmtree(target)
    try:
        shutil.copytree(ctx["source"], target, symlinks=True)
    except OSError:
        shutil.rmtree(target, ignore_errors=True)
        if strict:
            raise
        shutil.copytree(ctx["source"], target)
    except BaseException:
        shutil.rmtree(target, ignore_errors=True)
        raise
    return target


def _reject_candidate_openqodex(source):
    metadata = Path(source) / ".openqodex"
    try:
        metadata.lstat()
    except FileNotFoundError:
        supplied = False
    except OSError as error:
        raise ValueError(f"cannot inspect candidate .openqodex metadata: {error}") from error
    else:
        supplied = True
    index_entries = _workspace.records(_workspace.git_bytes(source, "ls-files", "--stage", "-z"))
    tracked = False
    for entry in index_entries:
        fields = entry.split(b"\t", 1)
        if len(fields) == 2:
            name = fields[1].replace(b"\\", b"/")
            if name == b".openqodex" or name.startswith(b".openqodex/"):
                tracked = True
                break
    require(not supplied and not tracked,
            "candidate-supplied root .openqodex metadata is unsupported for graph processing")


def graph_copy(ctx):
    """Create a unique, snapshot-verified disposable copy for graph tooling."""
    source = Path(ctx.get("source") or ctx["workspace"]).resolve()
    require(ctx.get("plan") and ctx.get("repo"), "graph copy requires a planned verified workspace")
    _reject_candidate_openqodex(source)
    _workspace.verify_workspace(ctx["repo"], ctx["plan"], source)
    before = _workspace.inventory(source)

    name = f"graph-{uuid.uuid4().hex}"
    copy_ctx = dict(ctx)
    copy_ctx["source"] = source
    target = disposable_copy(copy_ctx, name, strict=True)
    try:
        after_source = _workspace.inventory(source)
        require(before == after_source, "verified workspace changed while graph copy was created")
        copied = _workspace.inventory(target)
        require(before == copied, "graph copy differs from the verified workspace inventory")
        _workspace.verify_workspace(ctx["repo"], ctx["plan"], target)
    except BaseException:
        discard_copy(ctx, target)
        raise

    inventories = ctx.setdefault("graph_copy_inventories", {})
    inventories[str(target.resolve())] = before
    return target


def verify_graph_copy(ctx, target):
    """Require a graph job to preserve all candidate source bytes and modes."""
    jobs = (ctx["run_dir"] / "jobs").resolve()
    resolved = Path(target).resolve()
    require(jobs in resolved.parents, "graph copy is outside its disposable jobs directory")
    baseline = (ctx.get("graph_copy_inventories") or {}).get(str(resolved))
    require(baseline is not None, "graph copy has no recorded source inventory")
    require(_workspace.inventory(resolved) == baseline,
            "graph processing modified the verified source inventory")
    return None


def discard_copy(ctx, target):
    jobs = (ctx["run_dir"] / "jobs").resolve()
    resolved = Path(target).resolve()
    if jobs in resolved.parents:
        shutil.rmtree(resolved, ignore_errors=True)
