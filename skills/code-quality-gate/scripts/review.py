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
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
VERIFIER = HERE / "verify-report.py"
VERIFIER_SPEC = importlib.util.spec_from_file_location("gate_verifier", VERIFIER)
gate = importlib.util.module_from_spec(VERIFIER_SPEC)
VERIFIER_SPEC.loader.exec_module(gate)

TOOL_SPECS = {
    "gitleaks": ("secret-scan", ["--version"]),
    "semgrep": ("static-source-analysis", ["--version"]),
    "osv-scanner": ("dependency-scan", ["--version"]),
    "zizmor": ("workflow-analysis", ["--version"]),
    "supabase": ("database-policy-tests", ["--version"]),
    "openqodex": (None, ["--version"]),
}
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8", newline="\n")


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run_process(argv, cwd, timeout, env=None):
    started = time.monotonic()
    try:
        result = subprocess.run(argv, cwd=str(cwd), capture_output=True, timeout=timeout, env=env)
        return {"exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr,
                "seconds": round(time.monotonic() - started, 3), "error": None}
    except FileNotFoundError as error:
        return {"exit_code": None, "stdout": b"", "stderr": str(error).encode(), "seconds": 0.0, "error": "missing"}
    except subprocess.TimeoutExpired as error:
        return {"exit_code": None, "stdout": error.stdout or b"", "stderr": b"timeout",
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
        tools[name] = probe_version(discover(name, config), tail)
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


def relpath(value, repo):
    text = str(value or "").replace("\\", "/")
    path = Path(text)
    if path.is_absolute():
        try:
            text = path.resolve().relative_to(Path(repo).resolve()).as_posix()
        except ValueError:
            text = path.name
    text = text.lstrip("./").lstrip("/")
    parts = [part for part in PurePosixPath(text).parts if part not in ("..", ".", "")]
    text = "/".join(parts) if parts else "unknown"
    if ":" in text.split("/")[0]:
        text = PurePosixPath(text).name or "unknown"
    return text


def make_finding(rule, path, symbol, line, title, impact, evidence, remediation, severity, category, cwe=None):
    severity = severity if severity in SEVERITY_ORDER else "medium"
    finding = {"rule": str(rule), "path": path, "symbol": str(symbol), "line": max(1, int(line or 1)),
               "title": str(title)[:200] or str(rule), "impact": str(impact), "evidence": str(evidence),
               "remediation": str(remediation), "severity": severity, "state": "unverified",
               "category": category, "blocking": False}
    if cwe and re.fullmatch(r"CWE-[1-9][0-9]*", cwe):
        finding["cwe"] = cwe
    finding["fingerprint"] = gate.finding_id(finding)
    finding["blocking"] = gate.blocking(finding)
    return finding


def dedupe(findings):
    merged, order = {}, []
    for finding in findings:
        key = finding["fingerprint"]
        if key not in merged:
            merged[key] = dict(finding)
            order.append(key)
        else:
            current = merged[key]
            if SEVERITY_ORDER.get(finding["severity"], 2) > SEVERITY_ORDER.get(current["severity"], 2):
                current["severity"] = finding["severity"]
            if finding.get("category") == "security":
                current["category"] = "security"
            current["blocking"] = gate.blocking(current)
            note = f" Duplicate report merged (same rule/path/symbol); reported again at line {finding['line']}."
            if note.strip() not in current["evidence"]:
                current["evidence"] += note
    return [merged[key] for key in order]


def map_severity(value, default="medium"):
    text = str(value or "").lower()
    for name in ("critical", "high", "medium", "low", "info", "informational", "error", "warning"):
        if name == text or name in text:
            return {"informational": "info", "error": "high", "warning": "medium"}.get(name, name)
    return default


def parse_gitleaks(data, repo):
    findings = []
    for item in data if isinstance(data, list) else []:
        rule = item.get("RuleID") or "unknown"
        file = relpath(item.get("File"), repo)
        line = item.get("StartLine") or 1
        findings.append(make_finding(f"gitleaks:{rule}", file, rule, line, f"Possible secret ({rule})",
                                     "A credential may be exposed in source or history.",
                                     f"{item.get('Description', 'Secret-like content detected.')} at {file}:{line}; matched material redacted.",
                                     "Rotate the credential, remove it from history, and load secrets from an approved source.",
                                     "high", "security"))
    return findings


def parse_osv(data, repo):
    findings = []
    for result in (data or {}).get("results", []):
        source_path = ((result.get("source") or {}).get("path")) or "osv-scanner/results"
        for wrapped in result.get("packages", []):
            package = wrapped.get("package") or {}
            name, version = package.get("name", "unknown"), package.get("version", "")
            for vuln in wrapped.get("vulnerabilities", []):
                vid = vuln.get("id") or (vuln.get("aliases") or ["unknown"])[0]
                severity = map_severity(((vuln.get("database_specific") or {}).get("severity")), "high")
                findings.append(make_finding(f"osv:{vid}", relpath(source_path, repo), name, 1,
                                             str(vuln.get("summary") or vid)[:200],
                                             "Known vulnerability in a dependency.",
                                             f"{name}@{version} matches {vid}.",
                                             "Upgrade the dependency to a fixed version.",
                                             severity, "security"))
    return findings


def parse_semgrep(data, repo):
    findings = []
    for item in (data or {}).get("results", []):
        check = item.get("check_id", "unknown")
        extra = item.get("extra") or {}
        metadata = extra.get("metadata") or {}
        cwes = metadata.get("cwe") or []
        match = re.search(r"CWE-[1-9][0-9]*", " ".join(cwes if isinstance(cwes, list) else [str(cwes)]))
        message = str(extra.get("message") or check).splitlines()[0][:200]
        file = relpath(item.get("path"), repo)
        findings.append(make_finding(f"semgrep:{check}", file, check, (item.get("start") or {}).get("line", 1),
                                     message, "Static analysis finding.",
                                     f"{check}: {message}",
                                     "Fix the flagged pattern or document a reviewed exception.",
                                     map_severity(extra.get("severity"), "medium"),
                                     "security" if match else "quality", match.group(0) if match else None))
    return findings


def parse_zizmor(data, repo):
    findings = []
    for item in data if isinstance(data, list) else []:
        ident = item.get("ident") or item.get("id") or "unknown"
        desc = str(item.get("desc") or item.get("description") or item.get("title") or ident)
        locations = item.get("locations") or ([item["location"]] if item.get("location") else [])
        location = locations[0] if locations and isinstance(locations[0], dict) else {}
        row = location.get("row", location.get("line", 0))
        line = (row + 1) if location.get("row") is not None else row or 1
        file = relpath(location.get("path") or item.get("path") or ".github/workflows", repo)
        findings.append(make_finding(f"zizmor:{ident}", file, ident, line, desc[:200],
                                     "CI workflow security finding.",
                                     f"{ident}: {desc}",
                                     "Apply the zizmor remediation for this workflow check.",
                                     map_severity(item.get("severity"), "medium"), "security"))
    return findings


def generic_findings(data, repo, source):
    found = []
    stack = [data]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            rule = node.get("rule") or node.get("ruleId") or node.get("rule_id") or node.get("check_id")
            file = node.get("path") or node.get("file") or node.get("filePath")
            if rule and file and ("title" in node or "message" in node or "severity" in node or source in ("openqodex", "deepsec")):
                line = node.get("line") or (node.get("start") or {}).get("line", 1) if isinstance(node.get("start"), dict) else node.get("line", 1)
                title = str(node.get("title") or node.get("message") or rule).splitlines()[0][:200]
                found.append(make_finding(f"{source}:{rule}", relpath(file, repo), str(node.get("symbol") or rule), line,
                                          title, str(node.get("impact") or "Reviewer finding."),
                                          str(node.get("evidence") or title),
                                          str(node.get("remediation") or "Review and remediate."),
                                          map_severity(node.get("severity"), "medium"),
                                          "security" if node.get("category") == "security" else "quality"))
            stack.extend(node.values())
    return found


PARSERS = {"gitleaks": parse_gitleaks, "osv-scanner": parse_osv, "semgrep": parse_semgrep, "zizmor": parse_zizmor}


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


def execute_scanner(check_id, tool_name, argv, parser, ctx):
    out_json = ctx["raw_dir"] / f"{check_id}.json"
    out_json.unlink(missing_ok=True)
    argv = [str(a).replace("{raw}", str(out_json)).replace("{repo}", str(ctx["repo"])) for a in argv]
    result = run_process(argv, ctx["repo"], ctx["timeout"])
    step = Step(check_id, tool_name, ctx["versions"].get(tool_name))
    step.data["config_sha256"] = ctx.get("config_sha256")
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
        findings = parser(data, ctx["repo"])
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
    return store_step(step, ctx["run_dir"], [log, out_json])


def scanner_command(check_id, ctx):
    config, versions = ctx["config"], ctx["versions"]
    if check_id in (config.get("commands") or {}):
        command = config["commands"][check_id]
        argv = command["argv"] if isinstance(command, dict) else command
        return check_id, argv, None
    if check_id == "secret-scan" and versions.get("gitleaks"):
        raw = ctx["raw_dir"] / "secret-scan.json"
        return "gitleaks", ["gitleaks", "git", str(ctx["repo"]), "--report-format", "json",
                            "--report-path", str(raw), "--redact=100"], parse_gitleaks
    if check_id == "dependency-scan" and versions.get("osv-scanner"):
        raw = ctx["raw_dir"] / "dependency-scan.json"
        return "osv-scanner", ["osv-scanner", "scan", "source", "-r", str(ctx["repo"]),
                               "--format", "json", "--output-file", str(raw)], parse_osv
    if check_id == "static-source-analysis" and versions.get("semgrep"):
        conf = ((config.get("semgrep") or {}).get("config") or "")
        if not conf:
            return "semgrep", None, parse_semgrep
        raw = ctx["raw_dir"] / "static-source-analysis.json"
        return "semgrep", ["semgrep", "scan", "--metrics=off", "--json-output", str(raw),
                           "--config", str(conf), str(ctx["repo"])], parse_semgrep
    if check_id == "workflow-analysis" and versions.get("zizmor"):
        workflows = ctx["repo"] / ".github" / "workflows"
        target = str(workflows if workflows.is_dir() else ctx["repo"])
        return "zizmor", ["zizmor", target, "--format=json"], parse_zizmor
    if check_id == "database-policy-tests" and versions.get("supabase"):
        return "supabase", ["supabase", "db", "lint", "--level", "warning", "--fail-on", "warning"], None
    return None, None, None


def unavailable_step(check_id, reason, ctx):
    step = Step(check_id, check_id, None)
    step.data["status_note"] = reason
    log = ctx["raw_dir"] / f"{check_id}.log"
    log.write_text(reason + "\n", encoding="utf-8")
    return store_step(step, ctx["run_dir"], [log])


def step_reusable(step, ctx):
    if not step or not step.get("artifacts"):
        return False
    for artifact in step["artifacts"]:
        path = ctx["run_dir"] / artifact["reference"]
        if not path.is_file() or sha256_file(path) != artifact["sha256"]:
            return False
    current_version = ctx["versions"].get(step["tool"]) or "unknown"
    if step.get("tool_version") != current_version:
        return False
    if step.get("config_sha256") and ctx.get("config_sha256") and step["config_sha256"] != ctx["config_sha256"]:
        return False
    return True


def run_ai_review(kind, ctx):
    raw = ctx["raw_dir"] / f"{kind}.json"
    raw.unlink(missing_ok=True)
    log = ctx["raw_dir"] / f"{kind}.log"
    if kind == "openqodex":
        base = ((ctx["config"].get("providers") or {}).get("openqodex") or {}).get("base_ref") or ctx["plan"]["snapshot"]["base"]
        argv = [*executable_prefix("openqodex", ctx["config"]), "review", "--format", "json", "--output", str(raw), "--base", str(base)]
        tool = "openqodex"
    else:
        command = ((ctx["config"].get("providers") or {}).get("deepsec") or {}).get("command") or []
        argv = [str(a).replace("{repo}", str(ctx["repo"])).replace("{base}", str(ctx["plan"]["snapshot"]["base"]))
                 .replace("{out}", str(raw)).replace("{plan_id}", ctx["plan"]["plan_id"]) for a in command]
        tool = "deepsec"
    step = Step(f"review:{kind}", tool, ctx["versions"].get(tool))
    step.data["config_sha256"] = ctx.get("config_sha256")
    result = run_process(argv, ctx["repo"], ctx["ai_timeout"])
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
    findings = generic_findings(data, ctx["repo"], kind)
    step.data["raw_count"] = len(findings)
    step.data["findings"] = dedupe(findings)
    step.data["merged"] = step.data["raw_count"] - len(step.data["findings"])
    if result["exit_code"] == 2 or (kind == "openqodex" and result["exit_code"] not in (0, 1)):
        step.data["outcome"] = "error"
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
    return "PASS"


def coverage_rows(plan, evidence):
    return [{"path": path, "status": "reviewed", "evidence": evidence,
             "boundaries": sorted(b for b, paths in plan["independent_boundaries"].items() if path in paths)}
            for path in plan["paths"]]


STATE_RANK = {"refuted": 0, "resolved": 1, "unverified": 2, "confirmed": 3}


def merge_finding(merged, finding):
    current = merged.get(finding["fingerprint"])
    if current is None:
        merged[finding["fingerprint"]] = dict(finding)
        return
    if STATE_RANK.get(finding["state"], 2) > STATE_RANK.get(current["state"], 2):
        merged[finding["fingerprint"]] = dict(finding)
        current = merged[finding["fingerprint"]]
    if SEVERITY_ORDER.get(finding["severity"], 2) > SEVERITY_ORDER.get(current["severity"], 2):
        current["severity"] = finding["severity"]
    if finding.get("category") == "security":
        current["category"] = "security"
    current["blocking"] = gate.blocking(current)


def assemble(run_dir, registry_path=None):
    plan = load_json(run_dir / "plan.json")
    state = load_json(run_dir / "state.json")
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
                       "finding_refs": sorted(f["fingerprint"] for f in step["findings"]),
                       "execution": execution_record(step)})
    reviews = [{"reviewer": "host", "role": "primary", "snapshot_id": plan["snapshot_id"], "status": "INCOMPLETE",
                "evidence": "host review pending; run handoff and ingest-review", "finding_refs": [], "coverage": []}]
    for key, step in state["steps"].items():
        if not key.startswith("review:"):
            continue
        kind = key.split(":", 1)[1]
        reviews.append({"reviewer": kind, "role": "independent", "snapshot_id": plan["snapshot_id"],
                        "status": disposition(step, merged),
                        "evidence": step.get("status_note") or f"{step['tool']} independent review",
                        "finding_refs": sorted(f["fingerprint"] for f in step["findings"]),
                        "coverage": coverage_rows(plan, f"{kind} execution {kind}/run-1"),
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
            if "disagrees with" not in str(error):
                raise
    if verdict is None:
        raise ValueError("could not compute a consistent verdict")
    write_json(run_dir / "report.json", report)
    return report, result


def load_config(path):
    config = load_json(path) if path else {}
    repo = Path(config.get("_repo", "."))
    return config, repo


def do_run(args):
    run_dir = Path(args.run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "raw").mkdir(exist_ok=True)
    config, _ = load_config(args.config)
    plan, code = do_plan(args, run_dir)
    if plan is None:
        return code
    repo = Path(args.repo).resolve()
    budgets = config.get("budgets") or {}
    found = preflight(config)
    versions = {name: tool["version"] for name, tool in found["tools"].items()}
    commands_config = config.get("commands") or {}
    check_ids = list(plan["required_checks"])
    if plan["mode"] in ("STANDARD", "DEEP"):
        for check_id in plan["suggested_checks"]:
            tool_name, _argv, _parser = scanner_command(check_id, {"config": config, "versions": versions,
                                                                   "repo": repo, "raw_dir": run_dir / "raw"})
            if check_id not in check_ids and (tool_name or check_id in commands_config):
                check_ids.append(check_id)
    config_subset = {key: config.get(key) for key in ("commands", "executables", "providers", "semgrep")}
    config_sha256 = hashlib.sha256(json.dumps(config_subset, sort_keys=True, default=str).encode()).hexdigest()
    ctx = {"repo": repo, "run_dir": run_dir, "raw_dir": run_dir / "raw", "config": config,
           "versions": versions, "plan": plan, "timeout": int(budgets.get("tool_timeout_seconds", 600)),
           "ai_timeout": int(budgets.get("ai_timeout_seconds", 1800)), "config_sha256": config_sha256}
    state = load_json(run_dir / "state.json")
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
        if argv is None:
            if check_id == "static-source-analysis" and versions.get("semgrep"):
                reason = "semgrep config path is required in the operator config (semgrep.config)"
            elif check_id in TOOL_SPECS.values() or check_id in ("secret-scan", "dependency-scan", "static-source-analysis",
                                                                  "workflow-analysis", "database-policy-tests"):
                name = next((k for k, (c, _t) in TOOL_SPECS.items() if c == check_id), check_id)
                reason = f"{name} is not installed or not configured"
            else:
                reason = f"no adapter or configured command for required check {check_id}"
            state["steps"][check_id] = unavailable_step(check_id, reason, ctx)
        else:
            prefix = executable_prefix(str(argv[0]), config) if str(argv[0]) in TOOL_SPECS else []
            resolved = [*prefix, *argv[1:]] if prefix and prefix != [str(argv[0])] else list(argv)
            state["steps"][check_id] = execute_scanner(check_id, tool_name, resolved, parser, ctx)
        write_json(run_dir / "state.json", state)
    ai_jobs = []
    providers = config.get("providers") or {}
    if plan["mode"] != "FAST" or plan["require_independent"]:
        if (providers.get("openqodex") or {}).get("enabled", True) and versions.get("openqodex"):
            ai_jobs.append("openqodex")
    deepsec_cfg = providers.get("deepsec") or {}
    if deepsec_cfg.get("enabled"):
        if args.authorize_deepsec and deepsec_cfg.get("command"):
            ai_jobs.append("deepsec")
        else:
            note = "deepsec not run: requires operator command config and --authorize-deepsec"
            notes.append(note)
            state["steps"]["review:deepsec"] = unavailable_step("review:deepsec", note, ctx)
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
    report, readiness = assemble(run_dir, args.registry)
    summary = {"plan_id": plan["plan_id"], "mode": plan["mode"], "risk": plan["risk"], "verdict": readiness["verdict"],
               "blockers": readiness["blockers"], "gaps": readiness["gaps"],
               "report": str(run_dir / "report.json"), "notes": notes,
               "steps": {key: {"outcome": value["outcome"], "exit_code": value["exit_code"],
                               "raw_findings": value["raw_count"], "merged_duplicates": value["merged"],
                               "note": value["status_note"]} for key, value in state["steps"].items()}}
    print(json.dumps(summary, indent=2))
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
    normalized["fingerprint"] = gate.finding_id(normalized)
    normalized["blocking"] = gate.blocking(normalized)
    if "fingerprint" in finding and finding["fingerprint"] != normalized["fingerprint"]:
        raise ValueError("ingested finding fingerprint does not match rule/path/symbol")
    gate.validate_finding(normalized)
    return normalized


def do_ingest(args):
    run_dir = Path(args.run_dir)
    plan = load_json(run_dir / "plan.json")
    state = load_json(run_dir / "state.json")
    payload = load_json(args.file)
    repo = Path(args.repo).resolve()
    findings = [normalize_ingested(item, repo) for item in payload.get("findings", [])]
    coverage_paths = payload.get("coverage_paths") or []
    coverage = [{"path": path, "status": "reviewed", "evidence": payload.get("evidence") or "ingested reviewer coverage",
                 "boundaries": sorted(b for b, paths in plan["independent_boundaries"].items() if path in paths)}
                for path in coverage_paths]
    if args.role == "primary":
        complete = set(coverage_paths) >= set(plan["paths"])
    else:
        required_pairs = {(b, p) for b, paths in plan["independent_boundaries"].items() for p in paths}
        covered_pairs = {(boundary, path) for path in coverage_paths
                         for boundary in plan["independent_boundaries"] if path in plan["independent_boundaries"][boundary]}
        complete = required_pairs <= covered_pairs
    has_confirmed_blocking = any(f["state"] == "confirmed" and gate.blocking(f) for f in findings)
    record = {"reviewer": args.reviewer, "role": args.role, "snapshot_id": plan["snapshot_id"],
              "status": "FAIL" if has_confirmed_blocking else "PASS" if complete else "INCOMPLETE",
              "evidence": payload.get("evidence") or "ingested reviewer report",
              "finding_refs": sorted(f["fingerprint"] for f in findings), "coverage": coverage}
    if payload.get("execution"):
        record["execution"] = payload["execution"]
    state["reviews_ingested"] = [r for r in state.get("reviews_ingested", []) if r["record"]["reviewer"] != args.reviewer]
    state["reviews_ingested"].append({"record": record, "findings": findings})
    if args.role == "primary":
        record["reviewer"] = record["reviewer"] if args.reviewer != "host" else "host-ingested"
    write_json(run_dir / "state.json", state)
    report, readiness = assemble(run_dir, args.registry)
    print(json.dumps({"verdict": readiness["verdict"], "blockers": readiness["blockers"], "gaps": readiness["gaps"]}, indent=2))
    return 0 if readiness["verdict"] == "PASS" else 1


def do_triage(args):
    run_dir = Path(args.run_dir)
    state = load_json(run_dir / "state.json")
    found = 0
    pools = [state["steps"][k]["findings"] for k in state["steps"]]
    pools += [r["findings"] for r in state.get("reviews_ingested", [])]
    for pool in pools:
        for finding in pool:
            if finding["fingerprint"] == args.fingerprint:
                finding["state"] = args.state
                finding["evidence"] += f" Triaged {args.state}: {args.reason}"
                found += 1
    if not found:
        print(f"review: unknown finding {args.fingerprint}", file=sys.stderr)
        return 2
    write_json(run_dir / "state.json", state)
    _report, readiness = assemble(run_dir, args.registry)
    print(json.dumps({"verdict": readiness["verdict"], "blockers": readiness["blockers"], "gaps": readiness["gaps"]}, indent=2))
    return 0 if readiness["verdict"] == "PASS" else 1


def do_handoff(args):
    run_dir = Path(args.run_dir)
    plan = load_json(run_dir / "plan.json")
    config, _ = load_config(args.config)
    lines = [f"# {args.kind} review handoff", "", f"Snapshot: `{plan['snapshot_id']}`", f"Plan: `{plan['plan_id']}`",
             f"Mode: {plan['mode']}  Risk: {plan['risk']}", "", "Changed paths:"]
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
                  "Return ingest JSON: {\"evidence\": \"...\", \"coverage_paths\": [\"...\"], \"findings\": [{\"rule\": \"...\", \"path\": \"...\", \"symbol\": \"...\", \"line\": 1, \"title\": \"...\", \"severity\": \"high\", \"category\": \"security\", \"blocking\": true, \"evidence\": \"...\", \"impact\": \"...\", \"remediation\": \"...\"}]}"]
    target = run_dir / f"handoff-{args.kind}.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(str(target))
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    pre = commands.add_parser("preflight")
    pre.add_argument("--config")
    pre.add_argument("--repo", default=".")
    plan_cmd = commands.add_parser("plan")
    add_plan_arguments(plan_cmd)
    plan_cmd.add_argument("--run-dir")
    run_cmd = commands.add_parser("run")
    add_plan_arguments(run_cmd)
    run_cmd.add_argument("--run-dir", required=True)
    run_cmd.add_argument("--config")
    run_cmd.add_argument("--authorize-deepsec", action="store_true")
    run_cmd.add_argument("--registry")
    asm = commands.add_parser("assemble")
    asm.add_argument("--run-dir", required=True)
    asm.add_argument("--registry")
    ing = commands.add_parser("ingest-review")
    ing.add_argument("--run-dir", required=True)
    ing.add_argument("--file", required=True)
    ing.add_argument("--reviewer", required=True)
    ing.add_argument("--role", choices=("primary", "independent"), required=True)
    ing.add_argument("--repo", default=".")
    ing.add_argument("--registry")
    tri = commands.add_parser("triage")
    tri.add_argument("--run-dir", required=True)
    tri.add_argument("--fingerprint", required=True)
    tri.add_argument("--state", choices=("confirmed", "refuted", "unverified", "resolved"), required=True)
    tri.add_argument("--reason", required=True)
    tri.add_argument("--registry")
    hand = commands.add_parser("handoff")
    hand.add_argument("--run-dir", required=True)
    hand.add_argument("--kind", choices=("primary", "tob", "openqodex", "deepsec"), required=True)
    hand.add_argument("--config")
    ver = commands.add_parser("verify")
    add_plan_arguments(ver)
    ver.add_argument("--run-dir", required=True)
    ver.add_argument("--registry")
    ver.add_argument("--registry-sha256")
    ver.add_argument("--attestation")
    ver.add_argument("--attestation-sha256")
    args = parser.parse_args()
    try:
        if args.command == "preflight":
            config, _ = load_config(args.config)
            print(json.dumps(preflight(config), indent=2))
            return 0
        if args.command == "plan":
            plan, code = do_plan(args, Path(args.run_dir) if args.run_dir else None)
            if plan is not None:
                print(json.dumps(plan, indent=2))
            return code
        if args.command == "run":
            return do_run(args)
        if args.command == "assemble":
            _report, readiness = assemble(Path(args.run_dir), args.registry)
            print(json.dumps(readiness, indent=2))
            return 0 if readiness["verdict"] == "PASS" else 1
        if args.command == "ingest-review":
            return do_ingest(args)
        if args.command == "triage":
            return do_triage(args)
        if args.command == "handoff":
            return do_handoff(args)
        if args.command == "verify":
            extra = [*plan_args(args), "--repo", str(args.repo)]
            # verifier_call already adds --repo; rebuild without duplicate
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
            result = subprocess.run(argv, capture_output=True, text=True)
            print(result.stdout, end="")
            print(result.stderr, end="", file=sys.stderr)
            return result.returncode
    except (ValueError, OSError, json.JSONDecodeError) as error:
        print(f"review: {error}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
