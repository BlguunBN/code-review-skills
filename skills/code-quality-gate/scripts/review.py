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

TOOL_SPECS = {
    "gitleaks": ("secret-scan", ["--version"]),
    "semgrep": ("static-source-analysis", ["--version"]),
    "osv-scanner": ("dependency-scan", ["--version"]),
    "zizmor": ("workflow-analysis", ["--version"]),
    "supabase": ("database-lint", ["--version"]),
    "openqodex": (None, ["--version"]),
}
CHECK_TO_TOOL = {"secret-scan": "gitleaks", "dependency-scan": "osv-scanner",
                 "static-source-analysis": "semgrep", "workflow-analysis": "zizmor",
                 "database-lint": "supabase", "database-policy-tests": "supabase",
                 "database-security-advisor": "supabase"}
SUPPORTED_VERSIONS = {"gitleaks": (8, 19), "osv-scanner": (2, 0), "semgrep": (1, 0),
                      "zizmor": (1, 0), "supabase": (2, 0), "openqodex": (0, 29)}


def parse_version(text):
    match = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", str(text or ""))
    if not match:
        return None
    return tuple(int(part or 0) for part in match.groups())


def version_compatible(name, text):
    minimum = SUPPORTED_VERSIONS.get(name)
    if minimum is None:
        return None
    parsed = parse_version(text)
    if parsed is None:
        return None
    if minimum[0] == 0:
        return parsed[0] == 0 and parsed[:2] >= minimum
    return parsed[0] == minimum[0] and parsed >= minimum


def implementation_fingerprint():
    digest = hashlib.sha256()
    for name in ("review.py", "review_findings.py", "review_workspace.py", "verify-report.py"):
        path = HERE / name
        digest.update(name.encode())
        digest.update(path.read_bytes() if path.is_file() else b"missing")
    return digest.hexdigest()


QUIET = False


def say(text=""):
    if not QUIET:
        print(text)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _kill_group(process):
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], capture_output=True)
        else:
            import signal
            os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except OSError:
        try:
            process.kill()
        except OSError:
            pass


def run_process(argv, cwd, timeout, env=None):
    started = time.monotonic()
    kwargs = {"cwd": str(cwd), "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "env": env}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs["start_new_session"] = True
    try:
        process = subprocess.Popen(argv, **kwargs)
    except (FileNotFoundError, PermissionError, OSError) as error:
        return {"exit_code": None, "stdout": b"", "stderr": str(error).encode(),
                "seconds": round(time.monotonic() - started, 3), "error": "missing"}
    try:
        stdout, stderr = process.communicate(timeout=timeout)
        return {"exit_code": process.returncode, "stdout": stdout, "stderr": stderr,
                "seconds": round(time.monotonic() - started, 3), "error": None}
    except subprocess.TimeoutExpired as error:
        _kill_group(process)
        try:
            stdout, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            stdout, stderr = error.stdout or b"", b"timeout"
        return {"exit_code": None, "stdout": stdout or b"", "stderr": stderr or b"timeout",
                "seconds": round(time.monotonic() - started, 3), "error": "timeout"}

def executable_prefix(name, config):
    override = (config.get("executables") or {}).get(name)
    if isinstance(override, list):
        return [str(part) for part in override]
    return [str(override)] if override else [name]


def discover(name, config):
    prefix = executable_prefix(name, config)
    candidate = prefix[0]
    if len(prefix) > 1:
        path = prefix[-1] if Path(prefix[-1]).is_file() else None
    else:
        path = candidate if Path(candidate).is_file() else shutil.which(candidate)
    if not path:
        return {"name": name, "available": False, "path": None, "version": None, "note": f"{candidate} not found on PATH"}
    return {"name": name, "available": True, "path": path, "version": None, "note": "", "argv_prefix": prefix}


def probe_version(info, argv_tail):
    if not info["available"]:
        return info
    result = run_process([*info.get("argv_prefix", [info["path"]]), *argv_tail], Path.cwd(), 15)
    text = (result["stdout"] or result["stderr"]).decode(errors="replace").strip().splitlines()
    info["version"] = text[0].strip()[:120] if text else None
    if result["exit_code"] not in (0, None):
        info["note"] = f"version probe exit {result['exit_code']}"
    return info


def preflight(config):
    tools = {}
    for name, (_check, tail) in TOOL_SPECS.items():
        info = probe_version(discover(name, config), tail)
        minimum = SUPPORTED_VERSIONS.get(name)
        info["supported"] = f"{minimum[0]}.{minimum[1]}" if minimum else None
        info["compatible"] = version_compatible(name, info["version"]) if info["available"] else None
        tools[name] = info
    deepsec_paths = [discover("deepsec", config)]
    tools["deepsec"] = deepsec_paths[0]
    tools["git"] = probe_version(discover("git", config), ["--version"])
    return {"python": sys.version.split()[0], "platform": sys.platform, "tools": tools,
            "notes": ["OpenQodex documents macOS/Linux support; Windows behavior relies on recorded exit codes and artifacts.",
                      "Tool executables can be pinned through the operator config `executables` map."]}


def verifier_call(command, args, extra):
    argv = [sys.executable, str(VERIFIER), command, "--repo", str(args.repo), *extra]
    result = subprocess.run(argv, capture_output=True, text=True)
    return result


def plan_args(args):
    extra = ["--scope", args.scope, "--candidate", args.candidate, "--min-risk", args.min_risk]
    if args.base:
        extra += ["--base", args.base]
    if args.profile:
        extra += ["--profile", str(args.profile)]
    if args.strict:
        extra += ["--strict"]
    if args.policy_sha256:
        extra += ["--policy-sha256", args.policy_sha256]
    for surface in args.surface or []:
        extra += ["--surface", surface]
    if args.architecture:
        extra += ["--architecture"]
    return extra


def do_plan(args, run_dir=None):
    result = verifier_call("plan", args, plan_args(args))
    if result.returncode != 0:
        print(result.stderr.strip(), file=sys.stderr)
        return None, result.returncode
    plan = json.loads(result.stdout)
    if run_dir:
        run_dir = Path(run_dir).resolve()
        state_path = run_dir / "state.json"
        existing = load_json(state_path) if state_path.is_file() else None
        if existing and existing.get("plan_id") != plan["plan_id"] and existing.get("steps"):
            print("review: snapshot or policy changed; completed steps belong to another plan (use a fresh run directory)", file=sys.stderr)
            return None, 2
        write_json(run_dir / "plan.json", plan)
        state = existing or {"plan_id": plan["plan_id"], "steps": {}, "reviews_ingested": [], "notes": []}
        state["plan_id"] = plan["plan_id"]
        write_json(state_path, state)
    return plan, 0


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


def bind_step(step, executable, ctx):
    plan = ctx.get("plan") or {}
    step.data["plan_id"] = plan.get("plan_id")
    step.data["snapshot_id"] = plan.get("snapshot_id")
    step.data["config_sha256"] = ctx.get("config_sha256")
    step.data["implementation_sha256"] = ctx.get("implementation_sha256")
    if isinstance(executable, (list, tuple)):
        parts = [str(part) for part in executable]
    else:
        parts = [str(executable or step.data["tool"])]
    if len(parts) > 1 and Path(parts[1]).is_file() and Path(parts[1]).suffix.lower() in (".py", ".js", ".sh", ".cmd", ".bat", ".ps1"):
        parts = parts[:2]
    else:
        parts = parts[:1]
    resolved, identity = executable_identity(parts)
    step.data["executable_parts"] = resolved
    step.data["executable_sha256"] = identity
    bound = {"plan_id": plan.get("plan_id"), "snapshot": plan.get("snapshot"), "tool": step.data["tool"],
             "tool_version": step.data["tool_version"], "executable_sha256": identity,
             "config_sha256": step.data["config_sha256"], "implementation_sha256": step.data["implementation_sha256"],
             "ruleset_sha256": (ctx.get("ruleset_sha256s") or {}).get(step.data["tool"])}
    step.data["inputs_sha256"] = hashlib.sha256(
        json.dumps(bound, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()
    return step


def expected_inputs_sha256(step, ctx):
    plan = ctx.get("plan") or {}
    fresh_prefix = executable_prefix(step["tool"], ctx.get("config") or {})
    parts = list(fresh_prefix) if fresh_prefix else (step.get("executable_parts") or [step["tool"]])
    _resolved, identity = executable_identity(parts)
    bound = {"plan_id": plan.get("plan_id"), "snapshot": plan.get("snapshot"), "tool": step["tool"],
             "tool_version": ctx["versions"].get(step["tool"]) or "unknown", "executable_sha256": identity,
             "config_sha256": ctx.get("config_sha256"), "implementation_sha256": ctx.get("implementation_sha256"),
             "ruleset_sha256": (ctx.get("ruleset_sha256s") or {}).get(step["tool"])}
    return identity, hashlib.sha256(
        json.dumps(bound, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def execute_scanner(check_id, tool_name, argv, parser, ctx):
    source = ctx.get("source") or ctx["repo"]
    out_json = ctx["raw_dir"] / f"{check_id}.json"
    out_json.unlink(missing_ok=True)
    argv = [str(a).replace("{raw}", str(out_json)).replace("{repo}", str(source)).replace("{source}", str(source))
            for a in argv]
    result = run_process(argv, source, ctx["timeout"])
    step = Step(check_id, tool_name, ctx["versions"].get(tool_name))
    bind_step(step, list(argv) if argv else tool_name, ctx)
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
    if tool_name == "supabase" and step.data.get("outcome") in ("passed", "findings"):
        hook = ((ctx["config"].get("supabase") or {}).get("schema_identity_command"))
        if hook:
            hook_argv = [str(a).replace("{source}", str(source)).replace("{repo}", str(source))
                         .replace("{raw}", str(out_json)) for a in hook]
            hook_result = run_process(hook_argv, source, ctx["timeout"])
            if hook_result["error"] or hook_result["exit_code"] != 0:
                step.data["outcome"] = "error"
                step.data["findings"] = []
                step.data["status_note"] = "supabase schema identity hook failed"
            else:
                step.data["schema_identity_sha256"] = hashlib.sha256(hook_result["stdout"]).hexdigest()
                schema_file = ctx["raw_dir"] / f"{check_id}.schema.txt"
                schema_file.write_bytes(hook_result["stdout"])
                step.data["schema_artifact"] = schema_file.name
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
        return "gitleaks", ["gitleaks", mode, str(source), "--report-format", "json",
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
        if not ref_path.is_file():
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
        if {item["fingerprint"] for item in dedupe(recomputed)} != {item["fingerprint"] for item in step.get("findings", [])}:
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


def disposable_copy(ctx, name):
    jobs = (ctx["run_dir"] / "jobs").resolve()
    jobs.mkdir(parents=True, exist_ok=True)
    target = jobs / name
    if target.exists():
        shutil.rmtree(target)
    try:
        shutil.copytree(ctx["source"], target, symlinks=True)
    except OSError:
        shutil.rmtree(target, ignore_errors=True)
        shutil.copytree(ctx["source"], target)
    return target


def discard_copy(ctx, target):
    jobs = (ctx["run_dir"] / "jobs").resolve()
    resolved = Path(target).resolve()
    if jobs in resolved.parents:
        shutil.rmtree(resolved, ignore_errors=True)


def _job_error_step(kind, ctx, message):
    step = Step(f"review:{kind}", kind, ctx["versions"].get(kind))
    step.data["status_note"] = message
    log = ctx["raw_dir"] / f"{kind}.log"
    log.write_text(message + "\n", encoding="utf-8")
    return store_step(step, ctx["run_dir"], [log])


def run_ai_review(kind, ctx):
    job_source = None
    try:
        job_source = disposable_copy(ctx, f"review-{kind}")
        _workspace.verify_workspace(ctx["repo"], ctx["plan"], job_source)
        job_ctx = dict(ctx)
        job_ctx["source"] = job_source
        job_ctx["canonical"] = False
        step = _run_ai_review_inner(kind, job_ctx)
        _workspace.verify_workspace(ctx["repo"], ctx["plan"], job_source)
        return step
    except (ValueError, OSError) as error:
        return _job_error_step(kind, ctx, f"job workspace integrity check failed: {error}")
    finally:
        if job_source is not None:
            discard_copy(ctx, job_source)


def _run_ai_review_inner(kind, ctx):
    source = ctx.get("source") or ctx["repo"]
    raw = ctx["raw_dir"] / f"{kind}.json"
    raw.unlink(missing_ok=True)
    log = ctx["raw_dir"] / f"{kind}.log"
    plan_snapshot = ctx["plan"]["snapshot"]
    if kind == "openqodex":
        argv = [*executable_prefix("openqodex", ctx["config"]), "review", "--format", "json",
                "--output", str(raw), "--base", str(plan_snapshot["base"])]
        tool = "openqodex"
    else:
        command = ((ctx["config"].get("providers") or {}).get("deepsec") or {}).get("command") or []
        argv = [str(a).replace("{repo}", str(source)).replace("{source}", str(source))
                 .replace("{base}", str(plan_snapshot["base"])).replace("{head}", str(plan_snapshot["head"]))
                 .replace("{out}", str(raw)).replace("{plan_id}", ctx["plan"]["plan_id"]) for a in command]
        tool = "deepsec"
    step = Step(f"review:{kind}", tool, ctx["versions"].get(tool))
    bind_step(step, argv, ctx)
    step.data["scope_base"] = plan_snapshot["base"]
    step.data["scope_head"] = plan_snapshot["head"]
    result = run_process(argv, source, ctx["ai_timeout"])
    step.data["exit_code"] = result["exit_code"]
    step.data["seconds"] = result["seconds"]
    log.write_bytes(result["stdout"] + b"\n--- stderr ---\n" + result["stderr"])
    data = None
    if raw.is_file():
        try:
            data = load_json(raw)
        except (ValueError, OSError):
            data = None
    if data is None and result["error"] is None:
        try:
            data = json.loads(result["stdout"].decode(errors="replace"))
        except (ValueError, UnicodeDecodeError):
            data = None
    if result["error"] == "missing":
        step.data["status_note"] = f"{tool} executable not found"
        return store_step(step, ctx["run_dir"], [log])
    if result["error"] == "timeout":
        step.data["status_note"] = f"{tool} timed out after {ctx['ai_timeout']}s"
        return store_step(step, ctx["run_dir"], [log])
    if data is None:
        step.data["status_note"] = f"{tool} output was not parseable JSON (exit {result['exit_code']})"
        return store_step(step, ctx["run_dir"], [log, raw])
    partial_output = False
    try:
        findings, partial_output = generic_parse(data, source, kind, strict=False)
        if partial_output:
            require(bool(findings), f"{tool} reported partial output with no findings")
    except ValueError as error:
        step.data["status_note"] = f"{tool} output failed schema validation: {error}"
        return store_step(step, ctx["run_dir"], [log, raw])
    step.data["coverage_paths"] = sorted(set(extract_coverage_paths(data, source)) & set(ctx["plan"]["paths"]))
    step.data["coverage_records"] = [record for record in extract_coverage_records(data, source)
                                     if record["path"] in ctx["plan"]["paths"]]
    if partial_output:
        step.data["coverage_paths"] = []
        step.data["coverage_records"] = []
    for key in ("base", "base_ref"):
        if isinstance(data, dict) and isinstance(data.get(key), str) and data[key] != plan_snapshot["base"]:
            step.data["status_note"] = f"{tool} output scope base does not match the trusted plan"
            step.data["findings"] = []
            step.data["raw_count"] = len(findings)
            return store_step(step, ctx["run_dir"], [log, raw])
    for key in ("head", "head_ref"):
        if isinstance(data, dict) and isinstance(data.get(key), str) and data[key] != plan_snapshot["head"]:
            step.data["status_note"] = f"{tool} output scope head does not match the trusted plan"
            step.data["findings"] = []
            step.data["raw_count"] = len(findings)
            return store_step(step, ctx["run_dir"], [log, raw])
    step.data["raw_count"] = len(findings)
    step.data["findings"] = dedupe(findings)
    step.data["merged"] = step.data["raw_count"] - len(step.data["findings"])
    if partial_output:
        step.data["partial"] = True
        step.data["status_note"] = f"{tool} output was partial; findings preserved without coverage credit"
        step.data["outcome"] = "findings"
    elif result["exit_code"] == 2 or (kind == "openqodex" and result["exit_code"] not in (0, 1)):
        step.data["outcome"] = "error"
        step.data["findings"] = []
        step.data["status_note"] = f"{tool} exited {result['exit_code']}"
    elif findings:
        step.data["outcome"] = "findings"
    elif result["exit_code"] == 0:
        step.data["outcome"] = "passed"
    elif kind == "deepsec" and result["exit_code"] == 1:
        step.data["status_note"] = "deepsec exited 1 (findings) but output had none"
        step.data["outcome"] = "error"
    else:
        step.data["outcome"] = "failed"
    return store_step(step, ctx["run_dir"], [log, raw])


def execution_record(step):
    return {"reference": f"{step['id']}/run-1", "tool": step["tool"], "tool_version": step["tool_version"],
            "outcome": step["outcome"], "exit_code": step["exit_code"], "artifacts": step["artifacts"]}


def disposition(step, findings_by_fp):
    if step["outcome"] == "error":
        return "INCOMPLETE"
    if step["outcome"] == "failed":
        return "FAIL"
    if step["outcome"] == "findings":
        issues = [findings_by_fp[fp] for fp in (f["fingerprint"] for f in step["findings"]) if fp in findings_by_fp]
        if any(issue["state"] == "confirmed" and gate.blocking(issue) for issue in issues):
            return "FAIL"
    # Coverage incompleteness stays a readiness gap, not a status downgrade:
    # the verifier only accepts INCOMPLETE status with an error execution.
    return "PASS"



def coverage_entries_from_records(records, covered_paths, evidence):
    grouped = {}
    for record in records or []:
        bucket = grouped.setdefault(record["path"], {"reviewed": set(), "omitted": set(), "incomplete": set()})
        bucket[record["status"]].add(record["boundary"])
    entries = []
    for path in sorted(set(covered_paths) | set(grouped)):
        bucket = grouped.get(path, {"reviewed": set(), "omitted": set(), "incomplete": set()})
        entries.append({"path": path, "status": "reviewed", "evidence": evidence,
                        "boundaries": sorted(bucket["reviewed"]),
                        "omitted_boundaries": sorted(bucket["omitted"]),
                        "incomplete_boundaries": sorted(bucket["incomplete"])})
    return entries


def assemble(run_dir, registry_path=None):
    run_dir = Path(run_dir).resolve()
    plan = load_json(run_dir / "plan.json")
    state = load_json(run_dir / "state.json")
    for ingested in state.get("reviews_ingested", []):
        if ingested["record"].get("snapshot_id") != plan["snapshot_id"]:
            raise ValueError("ingested review snapshot_id does not match the plan")
    steps = {key: value for key, value in state["steps"].items() if not key.startswith("review:")}
    merged = {}
    for step in state["steps"].values():
        for finding in step["findings"]:
            merge_finding(merged, finding)
    # Ingested findings merge before any status is derived so a confirmed
    # ingested finding cannot be discarded by first-wins ordering.
    for ingested in state.get("reviews_ingested", []):
        for finding in ingested["findings"]:
            merge_finding(merged, finding)
    findings = [merged[key] for key in sorted(merged)]
    checks = []
    for check_id in sorted(steps):
        step = steps[check_id]
        checks.append({"id": check_id, "snapshot_id": plan["snapshot_id"],
                       "status": disposition(step, merged),
                       "evidence": step.get("status_note") or f"{step['tool']} run reference {check_id}/run-1",
                       "finding_refs": [] if step["outcome"] == "error" else sorted(f["fingerprint"] for f in step["findings"]),
                       "execution": execution_record(step)})
    reviews = [{"reviewer": "host", "role": "primary", "snapshot_id": plan["snapshot_id"], "status": "INCOMPLETE",
                "evidence": "host review pending; run handoff and ingest-review", "finding_refs": [], "coverage": []}]
    for key, step in state["steps"].items():
        if not key.startswith("review:"):
            continue
        kind = key.split(":", 1)[1]
        covered_paths = [path for path in step.get("coverage_paths", []) if path in plan["paths"]]
        coverage = coverage_entries_from_records(step.get("coverage_records") or [], covered_paths,
                                                 f"{kind} execution {kind}/run-1")
        status = disposition(step, merged)
        evidence = step.get("status_note") or f"{step['tool']} independent review"
        reviews.append({"reviewer": kind, "role": "independent", "snapshot_id": plan["snapshot_id"],
                        "status": status,
                        "evidence": evidence,
                        "finding_refs": [] if step["outcome"] == "error" else sorted(f["fingerprint"] for f in step["findings"]),
                        "coverage": coverage,
                        "execution": execution_record(step)})
    for ingested in state.get("reviews_ingested", []):
        reviews.append(ingested["record"])
    if any(review["reviewer"] == "host-ingested" for review in reviews):
        reviews = [review for review in reviews if review["reviewer"] != "host"]
    report = {"version": 2, "snapshot_id": plan["snapshot_id"], "plan_id": plan["plan_id"],
              "verdict": "INCOMPLETE", "checks": checks, "reviews": reviews, "findings": findings}
    registry = {}
    if registry_path:
        registry = {f["fingerprint"]: f for f in load_json(registry_path).get("findings", [])}
    verdict, result = None, None
    for candidate in ("PASS", "FAIL", "INCOMPLETE"):
        report["verdict"] = candidate
        try:
            result = gate.readiness(plan, report, registry)
            verdict = candidate
            break
        except ValueError as error:
            if not str(error).startswith("reported verdict"):
                raise
    if verdict is None:
        raise ValueError("could not compute a consistent verdict")
    write_json(run_dir / "report.json", report)
    return report, result


def load_config(path):
    config = load_json(path) if path else {}
    repo = Path(config.get("_repo", "."))
    return config, repo


def ruleset_sha256s(config, repo, source):
    result = {}
    def digest_path(path):
        path = Path(path)
        if not path.is_absolute():
            in_source = Path(source) / path
            path = in_source if in_source.exists() else Path(repo) / path
        if path.is_file():
            return sha256_file(path)
        if path.is_dir():
            digest = hashlib.sha256()
            for entry in sorted(p for p in path.rglob("*") if p.is_file()):
                digest.update(entry.relative_to(path).as_posix().encode())
                digest.update(entry.read_bytes())
            return digest.hexdigest()
        return None
    semgrep_conf = ((config.get("semgrep") or {}).get("config") or "")
    if semgrep_conf:
        result["semgrep"] = digest_path(semgrep_conf)
    gitleaks_conf = ((config.get("gitleaks") or {}).get("config") or "")
    if gitleaks_conf:
        result["gitleaks"] = digest_path(gitleaks_conf)
    supabase_parts = []
    migrations = Path(source) / "supabase" / "migrations"
    if migrations.is_dir():
        digest = hashlib.sha256()
        for entry in sorted(p for p in migrations.rglob("*") if p.is_file()):
            digest.update(entry.relative_to(migrations).as_posix().encode())
            digest.update(entry.read_bytes())
        supabase_parts.append(digest.hexdigest())
    config_path = Path(source) / "supabase" / "config.toml"
    if config_path.is_file():
        supabase_parts.append(sha256_file(config_path))
    ref_path = Path(source) / "supabase" / ".temp" / "project-ref"
    if ref_path.is_file():
        supabase_parts.append(sha256_file(ref_path))
    if supabase_parts:
        result["supabase"] = hashlib.sha256("|".join(supabase_parts).encode()).hexdigest()
    return result


def do_run(args):
    run_dir = Path(args.run_dir).resolve()
    config_path = getattr(args, "config", None)
    repo_candidate = Path(args.repo).resolve()
    if run_dir.is_relative_to(repo_candidate):
        if getattr(args, "strict", False):
            raise ValueError("strict execution requires the run directory outside the repository")
        probe = subprocess.run(["git", "-C", str(repo_candidate), "check-ignore", "-q",
                                run_dir.relative_to(repo_candidate).as_posix() + "/"],
                               capture_output=True)
        if probe.returncode != 0:
            raise ValueError("run directory inside the repository must be gitignored "
                             "(add it to .gitignore) or moved outside the repository")
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "raw").mkdir(exist_ok=True)
    if getattr(args, "strict", False) and not config_path and (repo_candidate / "reviewgate.json").is_file():
        raise ValueError("strict execution requires an explicit operator --config; "
                         "candidate reviewgate.json is not trusted")
    config_source = "explicit" if config_path else "none"
    if not config_path and (repo_candidate / "reviewgate.json").is_file():
        config_path = str(repo_candidate / "reviewgate.json")
        config_source = "candidate-proposed"
    config, _ = load_config(config_path)
    plan, code = do_plan(args, run_dir)
    if plan is None:
        return code
    repo = Path(args.repo).resolve()
    source = _workspace.materialize(repo, plan, run_dir)
    budgets = config.get("budgets") or {}
    found = preflight(config)
    versions = {name: tool["version"] for name, tool in found["tools"].items()}
    commands_config = config.get("commands") or {}
    check_ids = list(plan["required_checks"])
    if plan["mode"] in ("STANDARD", "DEEP"):
        for check_id in plan["suggested_checks"]:
            tool_name, _argv, _parser = scanner_command(check_id, {"config": config, "versions": versions,
                                                                   "repo": repo, "source": source,
                                                                   "raw_dir": run_dir / "raw"})
            if check_id not in check_ids and (tool_name or check_id in commands_config):
                check_ids.append(check_id)
    config_subset = {key: config.get(key) for key in ("commands", "executables", "providers", "semgrep", "gitleaks", "supabase")}
    config_sha256 = hashlib.sha256(json.dumps(config_subset, sort_keys=True, default=str).encode()).hexdigest()
    ctx = {"repo": repo, "source": source, "run_dir": run_dir, "raw_dir": run_dir / "raw", "config": config,
           "versions": versions, "plan": plan, "timeout": int(budgets.get("tool_timeout_seconds", 600)),
           "ai_timeout": int(budgets.get("ai_timeout_seconds", 1800)), "config_sha256": config_sha256,
           "implementation_sha256": implementation_fingerprint(),
           "ruleset_sha256s": ruleset_sha256s(config, repo, source),
           "canonical": True, "verify_after": True}
    state = load_json(run_dir / "state.json")
    state["config_sha256"] = config_sha256
    state["config_source"] = config_source
    state.pop("attestation_verified", None)
    notes = []
    for check_id in check_ids:
        existing = state["steps"].get(check_id)
        if existing and step_reusable(existing, ctx):
            notes.append(f"reused completed step {check_id}")
            continue
        tool_name, argv, parser = scanner_command(check_id, ctx)
        if check_id in commands_config and tool_name == check_id:
            tool_name = ((commands_config[check_id].get("tool") if isinstance(commands_config[check_id], dict) else None)
                         or check_id)
        mapped_tool = CHECK_TO_TOOL.get(check_id)
        incompatible = (mapped_tool and check_id not in commands_config
                        and (found["tools"].get(mapped_tool) or {}).get("compatible") is not True)
        if argv is None or incompatible:
            if incompatible:
                reason = f"{mapped_tool} version {versions.get(mapped_tool)} is outside the supported range"
            elif check_id == "database-security-advisor":
                reason = "supabase Security Advisor is not enabled by operator config or is blocked for the linked project"
            elif check_id == "static-source-analysis" and versions.get("semgrep"):
                reason = "semgrep config path is required in the operator config (semgrep.config)"
            elif check_id in CHECK_TO_TOOL:
                reason = f"{mapped_tool} is not installed or not configured"
            else:
                reason = f"no adapter or configured command for required check {check_id}"
            state["steps"][check_id] = unavailable_step(check_id, reason, ctx)
        else:
            prefix = executable_prefix(str(argv[0]), config) if str(argv[0]) in TOOL_SPECS else []
            resolved = [*prefix, *argv[1:]] if prefix and prefix != [str(argv[0])] else list(argv)
            if parser is None:
                job_ctx = dict(ctx)
                job_ctx["source"] = disposable_copy(ctx, check_id.replace("/", "_"))
                job_ctx["canonical"] = False
                try:
                    _argv2, _t2, _p2 = scanner_command(check_id, job_ctx)
                    prefix2 = executable_prefix(str(resolved[0]), config) if str(resolved[0]) in TOOL_SPECS else []
                    resolved2 = [*prefix2, *resolved[1:]] if prefix2 and prefix2 != [str(resolved[0])] else list(resolved)
                    state["steps"][check_id] = execute_scanner(check_id, tool_name, resolved2, parser, job_ctx)
                finally:
                    discard_copy(ctx, job_ctx["source"])
            else:
                state["steps"][check_id] = execute_scanner(check_id, tool_name, resolved, parser, ctx)
        write_json(run_dir / "state.json", state)
    ai_jobs = []
    providers = config.get("providers") or {}
    if plan["mode"] != "FAST" or plan["require_independent"]:
        if ((providers.get("openqodex") or {}).get("enabled", True) and versions.get("openqodex")
                and (found["tools"].get("openqodex") or {}).get("compatible") is True):
            ai_jobs.append("openqodex")
    deepsec_cfg = providers.get("deepsec") or {}
    if deepsec_cfg.get("enabled"):
        if args.authorize_deepsec and deepsec_cfg.get("command"):
            ai_jobs.append("deepsec")
        else:
            note = "deepsec not run: requires operator command config and --authorize-deepsec"
            notes.append(note)
            state["steps"]["review:deepsec"] = unavailable_step("review:deepsec", note, ctx)
    reusable_jobs = []
    for kind in ai_jobs:
        existing = state["steps"].get(f"review:{kind}")
        if existing and step_reusable(existing, ctx):
            notes.append(f"reused completed step review:{kind}")
        else:
            reusable_jobs.append(kind)
    ai_jobs = reusable_jobs
    max_ai = max(1, int(budgets.get("max_ai_reviews", 2)))
    if ai_jobs:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_ai, len(ai_jobs))) as pool:
            futures = {pool.submit(run_ai_review, kind, ctx): kind for kind in ai_jobs}
            for future in concurrent.futures.as_completed(futures):
                kind = futures[future]
                state["steps"][f"review:{kind}"] = future.result()
                write_json(run_dir / "state.json", state)
    state["notes"] = notes
    state["preflight"] = found
    write_json(run_dir / "state.json", state)
    try:
        _workspace.verify_workspace(repo, plan, source)
    except ValueError as error:
        print(f"review: final workspace integrity check failed: {error}", file=sys.stderr)
        return 2
    report, readiness = assemble(run_dir, args.registry)
    state["last_readiness"] = readiness
    write_json(run_dir / "state.json", state)
    summary = {"plan_id": plan["plan_id"], "mode": plan["mode"], "risk": plan["risk"], "verdict": readiness["verdict"],
               "blockers": readiness["blockers"], "gaps": readiness["gaps"],
               "report": str(run_dir / "report.json"), "notes": notes,
               "steps": {key: {"outcome": value["outcome"], "exit_code": value["exit_code"],
                               "raw_findings": value["raw_count"], "merged_duplicates": value["merged"],
                               "note": value["status_note"]} for key, value in state["steps"].items()}}
    say(json.dumps(summary, indent=2))
    return 0 if readiness["verdict"] == "PASS" else 1


def normalize_ingested(finding, repo):
    if not all(finding.get(k) for k in ("rule", "path", "symbol")):
        raise ValueError("ingested finding requires rule, path, symbol")
    normalized = {"rule": finding["rule"], "path": relpath(finding["path"], repo), "symbol": finding["symbol"],
                  "line": int(finding.get("line", 1)), "title": finding.get("title") or finding["rule"],
                  "impact": finding.get("impact") or "Reviewer reported impact.",
                  "evidence": finding.get("evidence") or "Reviewer evidence.",
                  "remediation": finding.get("remediation") or "Reviewer remediation.",
                  "severity": finding.get("severity") or "medium",
                  "state": finding.get("state") or "unverified",
                  "category": finding.get("category") or "quality",
                  "blocking": bool(finding.get("blocking", False))}
    if finding.get("cwe"):
        normalized["cwe"] = finding["cwe"]
    raw_occurrences = finding.get("occurrences")
    occurrence_holder = {"occurrences": [{"line": normalized["line"], "source": "ingested"}]}
    incoming = {"occurrences": [dict(item) for item in (raw_occurrences or []) if isinstance(item, dict)]}
    union_occurrences(occurrence_holder, incoming)
    occurrences = occurrence_holder["occurrences"]
    if occurrences:
        normalized["occurrences"] = occurrences
    normalized["fingerprint"] = gate.finding_id(normalized)
    for occurrence in normalized.get("occurrences", []):
        occurrence.setdefault("id", occurrence_id(normalized["fingerprint"], occurrence))
    normalized["blocking"] = gate.blocking(normalized)
    if "fingerprint" in finding and finding["fingerprint"] != normalized["fingerprint"]:
        raise ValueError("ingested finding fingerprint does not match rule/path/symbol")
    gate.validate_finding(normalized)
    return normalized


def confined_artifact(run_dir, reference):
    run_dir = Path(run_dir).resolve()
    path = (run_dir / reference).resolve()
    if run_dir not in path.parents:
        raise ValueError(f"artifact reference escapes the run directory: {reference}")
    return path


def do_ingest(args):
    run_dir = Path(args.run_dir).resolve()
    plan = load_json(run_dir / "plan.json")
    state = load_json(run_dir / "state.json")
    payload = load_json(args.file)
    if payload.get("snapshot_id") != plan["snapshot_id"]:
        raise ValueError("ingested report snapshot_id does not match the plan snapshot_id")
    if payload.get("plan_id") != plan["plan_id"]:
        raise ValueError("ingested report plan_id does not match the plan plan_id")
    repo = Path(args.repo).resolve()
    findings = [normalize_ingested(item, repo) for item in payload.get("findings", [])]
    coverage_paths = payload.get("coverage_paths") or []
    outside = [path for path in coverage_paths if path not in plan["paths"]]
    if outside:
        raise ValueError(f"ingested coverage_paths outside the plan paths: {outside}")
    execution = payload.get("execution")
    if execution:
        execution = dict(execution)
        for artifact in execution.get("artifacts", []):
            path = confined_artifact(run_dir, artifact["reference"])
            if not path.is_file() or sha256_file(path) != artifact["sha256"]:
                raise ValueError(f"ingested execution artifact missing or hash mismatch: {artifact['reference']}")
    required_pairs = {(b, p) for b, paths in plan["independent_boundaries"].items() for p in paths}
    records = []
    for raw_record in payload.get("coverage_records") or []:
        if not isinstance(raw_record, dict):
            raise ValueError("ingested coverage_records entries must be objects")
        record_path = relpath(raw_record.get("path") or raw_record.get("file") or "", repo)
        boundary = raw_record.get("boundary") or raw_record.get("surface")
        record_status = raw_record.get("status") or raw_record.get("state") or "reviewed"
        if record_status not in ("reviewed", "omitted", "incomplete"):
            raise ValueError(f"invalid ingested coverage record status: {record_status}")
        if record_path not in plan["paths"]:
            raise ValueError(f"ingested coverage record path outside the plan paths: {record_path}")
        if (boundary, record_path) not in required_pairs:
            raise ValueError(f"ingested coverage record boundary does not apply to path: {boundary} {record_path}")
        records.append({"path": record_path, "boundary": boundary, "status": record_status})
    coverage = coverage_entries_from_records(records, coverage_paths,
                                             payload.get("evidence") or "ingested reviewer coverage")
    if args.role == "primary":
        reviewed_paths = set(coverage_paths) | {r["path"] for r in records if r["status"] == "reviewed"}
        complete = reviewed_paths >= set(plan["paths"])
    else:
        covered_pairs = {(r["boundary"], r["path"]) for r in records if r["status"] == "reviewed"}
        complete = required_pairs <= covered_pairs
    has_confirmed_blocking = any(f["state"] == "confirmed" and gate.blocking(f) for f in findings)
    status = "FAIL" if has_confirmed_blocking else "PASS" if complete else "INCOMPLETE"
    if execution:
        outcome = execution.get("outcome")
        allowed = {"PASS": ("passed", "findings"), "FAIL": ("failed", "findings"), "INCOMPLETE": ("error",)}
        if outcome is not None and outcome not in allowed[status]:
            raise ValueError(f"ingested execution outcome {outcome} disagrees with record status {status}")
        if outcome == "error" and findings:
            raise ValueError("ingested error-outcome execution cannot carry finding references")
    record = {"reviewer": args.reviewer, "role": args.role, "snapshot_id": plan["snapshot_id"],
              "status": status,
              "evidence": payload.get("evidence") or "ingested reviewer report",
              "finding_refs": sorted(f["fingerprint"] for f in findings), "coverage": coverage}
    if execution:
        record["execution"] = execution
    def _base_name(name):
        return name[: -len("-ingested")] if name.endswith("-ingested") else name
    state["reviews_ingested"] = [r for r in state.get("reviews_ingested", [])
                                 if _base_name(r["record"]["reviewer"]) != args.reviewer]
    state["reviews_ingested"].append({"record": record, "findings": findings})
    if args.role == "primary":
        record["reviewer"] = record["reviewer"] if args.reviewer != "host" else "host-ingested"
    state.pop("attestation_verified", None)
    write_json(run_dir / "state.json", state)
    report, readiness = assemble(run_dir, args.registry)
    say(json.dumps({"verdict": readiness["verdict"], "blockers": readiness["blockers"], "gaps": readiness["gaps"]}, indent=2))
    return 0 if readiness["verdict"] == "PASS" else 1


def do_triage(args):
    run_dir = Path(args.run_dir).resolve()
    state = load_json(run_dir / "state.json")
    selector = getattr(args, "occurrence", None)
    pools = [state["steps"][k]["findings"] for k in state["steps"]]
    pools += [r["findings"] for r in state.get("reviews_ingested", [])]
    def matches(finding):
        return finding["fingerprint"] == args.fingerprint
    def occurrence_matches(occurrence):
        label = f"{occurrence.get('source')}:{occurrence.get('line')}"
        return selector in (occurrence.get("id") or "", occurrence.get("native_id") or "", label)
    if selector:
        any_hit = any(occurrence_matches(occ) for pool in pools for finding in pool if matches(finding)
                      for occ in finding.get("occurrences", []))
        if not any_hit:
            print(f"review: unknown occurrence {selector} for finding {args.fingerprint}", file=sys.stderr)
            return 2
    found = 0
    for pool in pools:
        for finding in pool:
            if matches(finding):
                if selector:
                    for occurrence in finding.get("occurrences", []):
                        if occurrence_matches(occurrence):
                            occurrence["state"] = args.state
                            found += 1
                else:
                    finding["state"] = args.state
                    found += 1
                finding["evidence"] += f" Triaged {args.state}: {args.reason}"
    if not found:
        print(f"review: unknown finding {args.fingerprint}", file=sys.stderr)
        return 2
    state.pop("attestation_verified", None)
    write_json(run_dir / "state.json", state)
    _report, readiness = assemble(run_dir, args.registry)
    say(json.dumps({"verdict": readiness["verdict"], "blockers": readiness["blockers"], "gaps": readiness["gaps"]}, indent=2))
    return 0 if readiness["verdict"] == "PASS" else 1


def do_handoff(args):
    run_dir = Path(args.run_dir).resolve()
    plan = load_json(run_dir / "plan.json")
    config, _ = load_config(args.config)
    lines = [f"# {args.kind} review handoff", "", f"Snapshot: `{plan['snapshot_id']}`", f"Plan: `{plan['plan_id']}`",
             f"Mode: {plan['mode']}  Risk: {plan['risk']}",
             f"Immutable workspace: `{run_dir / 'workspace'}` (inspect this tree, not the live checkout)",
             "Ingest is rejected unless the payload carries the exact snapshot_id and plan_id above. "
             "Claim coverage only for paths actually reviewed.", "", "Changed paths:"]
    lines += [f"- `{path}`" for path in plan["paths"]]
    lines += ["", "Independent boundaries:"]
    lines += [f"- `{b}`: {', '.join(paths)}" for b, paths in sorted(plan["independent_boundaries"].items())] or ["- none"]
    if args.kind == "tob":
        skills_dir = ((config.get("providers") or {}).get("trailofbits") or {}).get("skills_dir") or ""
        lines += ["", "Load only the relevant installed Trail of Bits methodology (upstream CC-BY-SA-4.0; content is not copied here):"]
        for plugin in ("differential-review", "audit-context-building", "variant-analysis"):
            found = "found" if skills_dir and (Path(skills_dir) / "plugins" / plugin).is_dir() else "not located at configured path"
            lines.append(f"- `{plugin}` ({found})")
    elif args.kind == "deepsec":
        lines += ["", "Deepsec is optional and read-only here. Do not upload sensitive source or enroll the repository without explicit operator authorization.",
                  "Record uncovered paths and budget interruptions; preserve prior unresolved findings as existing, not new."]
    elif args.kind == "openqodex":
        lines += ["", "Fallback host-agent flow: run `openqodex review --agent` for a brief, write `agent-findings.json`, then run `openqodex review --finalize`.",
                  "Record the run receipts and artifacts with ingest-review or the execution record."]
    else:
        lines += ["", "Review every changed path against the originating spec and traced security boundaries.",
                  f"Return ingest JSON including \"snapshot_id\": \"{plan['snapshot_id']}\" and \"plan_id\": \"{plan['plan_id']}\": "
                  "{\"evidence\": \"...\", \"coverage_paths\": [\"...\"], \"findings\": [{\"rule\": \"...\", \"path\": \"...\", \"symbol\": \"...\", \"line\": 1, \"title\": \"...\", \"severity\": \"high\", \"category\": \"security\", \"blocking\": true, \"evidence\": \"...\", \"impact\": \"...\", \"remediation\": \"...\"}]}"]
    target = run_dir / f"handoff-{args.kind}.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    say(str(target))
    return 0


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



ENVELOPE_DONE = False


def build_envelope(command, run_dir, extra=None):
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
        verified_flag = state.get("attestation_verified")
        verified_ok = False
        if isinstance(verified_flag, dict) and verified_flag.get("report_sha256"):
            report_file = Path(run_dir) / "report.json"
            if report_file.is_file():
                verified_ok = hashlib.sha256(report_file.read_bytes()).hexdigest() == verified_flag["report_sha256"]
        if env["verdict"] == "PASS" and verified_ok:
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


def do_doctor(args):
    config, _ = _config_for(args)
    found = preflight(config)
    tools = found["tools"]
    missing = [name for name, info in tools.items() if name != "git" and not info.get("available")]
    say(f"python {found['python']} on {found['platform']}")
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
    if QUIET:
        global ENVELOPE_DONE
        summary = {name: {"available": info.get("available"), "version": info.get("version"),
                          "compatible": info.get("compatible"), "supported": info.get("supported")}
                   for name, info in tools.items()}
        print(json.dumps(build_envelope("doctor", None,
                                        {"execution_status": "complete", "tools": summary,
                                         "missing_checks": sorted(missing)}), indent=2))
        ENVELOPE_DONE = True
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


def do_report(args):
    run_dir = Path(args.run_dir).resolve()
    report_path = run_dir / "report.json"
    require(report_path.is_file(), f"no report in {run_dir}; run review first")
    report = load_json(report_path)
    if getattr(args, "format", "md") == "json":
        say(json.dumps(report, indent=2))
        return 0
    plan = load_json(run_dir / "plan.json") if (run_dir / "plan.json").is_file() else {}
    state = load_json(run_dir / "state.json") if (run_dir / "state.json").is_file() else {}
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


def _apply_mode_floor(args):
    floor = {"fast": "low", "standard": "standard", "deep": "high"}.get(getattr(args, "mode", None))
    if floor and gate.RISKS.index(floor) > gate.RISKS.index(args.min_risk):
        args.min_risk = floor


def dispatch(args):
    command = args.command
    if command == "preflight":
        config, _ = _config_for(args)
        found = preflight(config)
        if QUIET:
            global ENVELOPE_DONE
            summary = {name: {"available": info.get("available"), "version": info.get("version"),
                              "compatible": info.get("compatible"), "supported": info.get("supported")}
                       for name, info in found["tools"].items()}
            print(json.dumps(build_envelope("preflight", None,
                                            {"execution_status": "complete", "tools": summary}), indent=2))
            ENVELOPE_DONE = True
        else:
            print(json.dumps(found, indent=2))
        return 0
    if command == "plan":
        plan, code = do_plan(args, Path(args.run_dir) if getattr(args, "run_dir", None) else None)
        if plan is not None and not QUIET:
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
        result = subprocess.run(argv, capture_output=True, text=True)
        print(result.stderr, end="", file=sys.stderr)
        if result.returncode == 0:
            state_path = Path(args.run_dir) / "state.json"
            state = load_json(state_path)
            report_file = Path(args.run_dir) / "report.json"
            state["attestation_verified"] = {
                "report_sha256": hashlib.sha256(report_file.read_bytes()).hexdigest(),
                "attestation_sha256": attestation_sha}
            write_json(state_path, state)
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
        result = subprocess.run(argv, capture_output=True, text=True)
        if QUIET:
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
    run_cmd.add_argument("--authorize-deepsec", action="store_true")
    run_cmd.add_argument("--registry")
    run_cmd.add_argument("--json", action="store_true")
    for alias in ("review", "resume", "pre-pr", "audit"):
        sub = commands.add_parser(alias)
        add_plan_arguments(sub)
        sub.add_argument("--run-dir", required=True)
        sub.add_argument("--config")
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
    rep_cmd.add_argument("--format", choices=("md", "json"), default="md")
    rep_cmd.add_argument("--out")
    rep_cmd.add_argument("--json", action="store_true")
    args = parser.parse_args()
    global QUIET, ENVELOPE_DONE
    QUIET = bool(getattr(args, "json", False))
    ENVELOPE_DONE = False
    try:
        rc = dispatch(args)
    except (ValueError, OSError, json.JSONDecodeError) as error:
        if QUIET:
            print(json.dumps(build_envelope(args.command, getattr(args, "run_dir", None),
                                            {"execution_status": "invalid",
                                             "limitations": [str(error)]}), indent=2))
        else:
            print(f"review: {error}", file=sys.stderr)
        return 2
    if QUIET and not ENVELOPE_DONE and args.command != "verify":
        print(json.dumps(build_envelope(args.command, getattr(args, "run_dir", None)), indent=2))
    return rc


if __name__ == "__main__":
    sys.exit(main())
