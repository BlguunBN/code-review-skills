#!/usr/bin/env python3
"""AI review providers extracted from review.py (RG-007)."""
import concurrent.futures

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
import execution_policy
import receipts
import worker
import review_workspace as _workspace
from runners import executable_prefix, run_process
from scanners import Step, bind_step, discard_copy, disposable_copy, store_step
from store import load_json, require, say
def _job_error_step(kind, ctx, message):
    step = Step(f"review:{kind}", kind, ctx["versions"].get(kind))
    bind_step(step, kind, ctx)
    step.data["status_note"] = message
    log = ctx["raw_dir"] / f"{kind}.log"
    log.write_text(message + "\n", encoding="utf-8")
    return store_step(step, ctx["run_dir"], [log])


def run_ai_review(kind, ctx):
    policy, applies = execution_policy.context_policy(ctx)
    if applies and not execution_policy.authorize(policy, "investigate"):
        return _job_error_step(kind, ctx, "execution policy does not authorize model review")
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
    if ctx.get("packet_sha256"):
        step.data["context_delivery"] = "unsupported"
    if ctx.get("worker") is not None:
        step.data["execution_lane"] = "restricted-worker"
        step.data["worker_image"] = ctx["worker"].get("image")
    step.data["scope_base"] = plan_snapshot["base"]
    step.data["scope_head"] = plan_snapshot["head"]
    worker_scratch = None
    job = None
    if ctx.get("worker") is not None:
        from scanners import _worker_job
        try:
            job = _worker_job(f"review-{kind}", argv, source, ctx, ctx["worker"], ctx["ai_timeout"])
            worker_scratch = Path(job["scratch"])
            result = worker.execute(job, ctx["worker"])
        except (ValueError, OSError) as error:
            return _job_error_step(kind, ctx, f"worker execution unavailable: {error}")
    else:
        result = run_process(argv, source, ctx["ai_timeout"], scratch=ctx.get("scratch_dir"))
    if ctx.get("worker") is not None and job is not None and not result["error"]:
        plan_doc = ctx.get("plan") or {}
        identity = {
            "id": job["id"],
            "plan_id": plan_doc.get("plan_id"),
            "snapshot_id": plan_doc.get("snapshot_id"),
            "policy_id": plan_doc.get("policy_id"),
            "tool": tool,
            "tool_version": ctx["versions"].get(tool),
            "image": ctx["worker"].get("image"),
            "context_sha256": ctx.get("packet_sha256"),
            "config_sha256": ctx.get("config_sha256"),
            "authority": "test",
            "reviewer": kind,
        }
        try:
            finalized = receipts.finalize(ctx["run_dir"], identity, result)
        except (ValueError, OSError) as error:
            return _job_error_step(kind, ctx, f"receipt finalization failed: {error}")
        step.data["receipt"] = {
            "reference": f"raw/jobs/{job['id']}/receipt.json",
            "sha256": finalized.get("receipt_sha256"),
            "job_id": job["id"],
            "plan_id": identity["plan_id"],
            "snapshot_id": identity["snapshot_id"],
            "policy_id": identity["policy_id"],
            "tool": tool,
            "image": identity["image"],
            "context_sha256": identity["context_sha256"],
            "config_sha256": identity["config_sha256"],
        }
    step.data["exit_code"] = result["exit_code"]
    step.data["seconds"] = result["seconds"]
    log.write_bytes(result["stdout"] + b"\n--- stderr ---\n" + result["stderr"])
    if ctx.get("worker") is not None and result["error"]:
        step.data["status_note"] = f"worker execution unavailable: {result['error']}"
        return store_step(step, ctx["run_dir"], [log] + ([raw] if raw.is_file() else []))
    if worker_scratch is not None and (worker_scratch / "raw").is_dir():
        from scanners import _copyback_tree
        try:
            _copyback_tree(worker_scratch / "raw", ctx["raw_dir"])
        except (ValueError, OSError) as error:
            return _job_error_step(kind, ctx, f"worker execution unavailable: {error}")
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
