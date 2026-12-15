#!/usr/bin/env python3
"""Process runners and run orchestration extracted from review.py (RG-007):
tool discovery, version probes, verifier subprocess calls, plan/run commands."""
import concurrent.futures

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
VERIFIER = HERE / "verify-report.py"

import review_findings as _findings
import review_workspace as _workspace

from review_findings import (
    PARSERS, SEVERITY_ORDER, STATE_RANK, dedupe, extract_coverage_paths, extract_coverage_records, generic_findings,
    generic_parse, occurrence_id, load_json, make_finding, map_severity, merge_finding, parse_deepsec, parse_gitleaks,
    parse_openqodex, parse_osv, parse_semgrep, parse_zizmor, relpath, sha256_file, union_occurrences, write_json,
)
import execution_policy
import routing
import worker
import store
from store import (
    CHECK_TO_TOOL, SUPPORTED_VERSIONS, TOOL_SPECS, assemble, coverage_entries_from_records,
    disposition, execution_record, load_config, load_json, require, ruleset_sha256s, say, write_json,
)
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


def runtime_names():
    """Return the ordered set of required runtime modules shipped in the wheel."""
    return (
        "review.py",
        "review_findings.py",
        "review_workspace.py",
        "oq_graph.py",
        "impact.py",
        "review_context.py",
        "run_guard.py",
        "execution_policy.py",
        "worker.py",
        "receipts.py",
        "db_evidence.py",
        "routing.py",
        "model_adapter.py",
        "challenge.py",
        "history.py",
        "verify-report.py",
        "store.py",
        "runners.py",
        "scanners.py",
        "providers.py",
        "reporting.py",
    )


def implementation_fingerprint():
    digest = hashlib.sha256()
    for name in runtime_names():
        path = HERE / name
        if not path.is_file():
            raise FileNotFoundError(f"required runtime module is missing: {name}")
        content = path.read_bytes()
        digest.update(name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
    return digest.hexdigest()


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


_CHILD_ENV_ALLOWLIST = {
    "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR",
    "HOME", "USERPROFILE", "LANG", "LC_ALL", "TZ", "PYTHONIOENCODING", "PYTHONUTF8",
    "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "APPDATA", "LOCALAPPDATA",
}


def _child_env(env=None, scratch=None):
    """Scrubbed environment for tool children. Secrets never inherit.

    Extra names pass only when the operator lists them in
    REVIEWGATE_CHILD_ENV_PASSTHROUGH (comma separated). FAKE_* test knobs
    pass so the fixture tools keep working under the test suite. When a
    scratch directory is given (V5 trusted-local runs), the strict
    execution_policy environment applies instead: no FAKE_*, no ambient
    Git overrides, and signing keys never reach tool children.
    """
    if scratch is not None:
        return execution_policy.child_env(os.environ if env is None else env, scratch)
    passthrough = {name.strip() for name in os.environ.get("REVIEWGATE_CHILD_ENV_PASSTHROUGH", "").split(",") if name.strip()}
    source = os.environ if env is None else env
    scrubbed = {}
    for key, value in source.items():
        if key.upper() in _CHILD_ENV_ALLOWLIST or key.startswith("FAKE_") or key in passthrough:
            scrubbed[key] = value
    return scrubbed


def run_process(argv, cwd, timeout, env=None, scratch=None):
    started = time.monotonic()
    kwargs = {"cwd": str(cwd), "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "env": _child_env(env, scratch)}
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

def collect_graph_context(ctx):
    """Run the qualified local graph adapter with its bounded process runner."""
    from oq_graph import bounded_invoke, collect
    scratch = ctx.get("scratch_dir") if isinstance(ctx, dict) else None
    worker_policy = ctx.get("worker") if isinstance(ctx, dict) else None
    return collect(ctx, lambda argv, cwd, timeout: bounded_invoke(
        argv, cwd, timeout, scratch=scratch, worker=worker_policy))


def _refuse_reserved_commands(config):
    if not isinstance(config, dict) or "commands" not in config:
        return
    commands = config.get("commands")
    require(isinstance(commands, dict), "commands must be an object")
    overlap = sorted(set(commands) & routing.RESERVED_CHECKS)
    require(not overlap,
            f"reserved V5 checks cannot be overridden by generic commands: {overlap}")


def _v5_settings(config):
    """Validate the opt-in v5 block; return None when the feature is disabled."""
    settings = (config or {}).get("v5")
    if settings is None:
        return None
    if not isinstance(settings, dict):
        raise ValueError("v5 configuration must be an object")
    if not settings.get("enabled"):
        return None
    execution = settings.get("execution", "trusted-local")
    if execution not in ("trusted-local", "restricted"):
        raise ValueError("v5 execution lane must be trusted-local or restricted")
    graph_mode = settings.get("graph", "optional")
    if graph_mode not in ("optional", "required", "disabled"):
        raise ValueError("v5 graph mode must be optional, required, or disabled")
    source_paths = settings.get("source_paths") or []
    if not isinstance(source_paths, list) or not all(isinstance(p, str) for p in source_paths):
        raise ValueError("v5 source_paths must be a list of strings")
    result = {"graph": graph_mode, "source_paths": source_paths, "execution": execution}
    if execution == "restricted":
        bundle = settings.get("bundle")
        bundle_sha256 = settings.get("bundle_sha256")
        if not (isinstance(bundle, str) and Path(bundle).is_absolute()
                and isinstance(bundle_sha256, str)
                and re.fullmatch(r"[0-9a-f]{64}", bundle_sha256 or "")):
            raise ValueError("restricted lane requires an absolute bundle path "
                             "and a bundle_sha256 pin")
        result.update({"bundle": bundle, "bundle_sha256": bundle_sha256})
    return result


def _atomic_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def prepare_context(ctx):
    """Build the opt-in V5 context packet for an explicitly trusted run.

    Returns None when the feature is disabled (legacy runs are untouched).
    Writes context/packet.json and context/graph-receipt.json atomically
    under the run directory and returns the packet reference + digest.
    """
    settings = _v5_settings(ctx.get("config") or {})
    if settings is None:
        return None
    require(ctx.get("config_source") == "explicit",
            "v5 context requires an explicit operator --config; "
            "auto-discovered configuration is never trusted")
    # The config-derived policy is authoritative inside prepare_context; a
    # caller-supplied ctx policy may only narrow it, never upgrade it.
    require(execution_policy.authorize(execution_policy.policy_for(ctx.get("config") or {}), "investigate"),
            "execution policy does not authorize graph investigation")
    ctx_policy = ctx.get("execution_policy")
    if isinstance(ctx_policy, dict):
        require(execution_policy.authorize(ctx_policy, "investigate"),
                "execution policy does not authorize graph investigation")
    repo = Path(ctx["repo"]).resolve()
    run_dir = Path(ctx["run_dir"]).resolve()
    require(not run_dir.is_relative_to(repo),
            "v5 context requires the run directory outside the repository")
    config_path = ctx.get("config_path")
    config_digest = ctx.get("config_digest")
    require(isinstance(config_digest, str) and re.fullmatch(r"[0-9a-f]{64}", config_digest or "")
            and config_path and Path(config_path).is_file()
            and sha256_file(config_path) == config_digest,
            "v5 context requires a verifiable explicit operator config digest")
    require(not Path(config_path).resolve().is_relative_to(repo) or ctx.get("config_pinned"),
            "v5 context requires an operator config outside the repository "
            "or a verified --config-sha256 pin")
    plan = ctx["plan"]
    source = ctx.get("source") or repo
    if settings["graph"] == "disabled":
        graph = {"status": "unavailable", "version": None, "generation": None,
                 "edges": [], "omissions": ["graph collection disabled by operator config"]}
    else:
        graph = collect_graph_context(ctx)
        if not isinstance(graph, dict):
            graph = {"status": "unavailable", "version": None, "generation": None,
                     "edges": [], "omissions": ["graph collection returned no result"]}
        elif graph.get("status") not in ("complete", "partial", "unavailable"):
            known = graph.get("omissions") if isinstance(graph.get("omissions"), list) else []
            graph = dict(graph, status="unavailable",
                         omissions=[*known, "graph collection status invalid"])
    if settings["graph"] == "required" and graph.get("status") != "complete":
        raise ValueError("v5 graph mode is required but the graph is not complete; "
                         "refusing to hand off without mandatory graph evidence")
    from impact import analyze
    from review_context import pack_with_stats, receipt
    analysis = analyze(plan, source, graph)
    packet, packet_stats = pack_with_stats(plan, graph, analysis, source,
                                           allow=settings["source_paths"])
    packet_receipt = receipt(graph, packet)
    decoded = json.loads(packet.decode("utf-8"))
    graph_coverage = decoded.get("graph_coverage") or {}
    info = {"reference": "context/packet.json", "sha256": packet_receipt["packet_sha256"],
            "status": decoded.get("graph_status") or graph.get("status"),
            "mode": decoded.get("mode"), "omissions": decoded.get("omissions") or [],
            "graph_coverage": graph_coverage, "packet_stats": packet_stats}
    _atomic_write(run_dir / "context" / "packet.json", packet)
    receipt_doc = {"packet_sha256": packet_receipt["packet_sha256"],
                   "generation": packet_receipt["generation"],
                   "graph_status": info["status"], "graph_version": decoded.get("graph_version"),
                   "graph_coverage": graph_coverage, "packet_stats": packet_stats}
    _atomic_write(run_dir / "context" / "graph-receipt.json",
                  json.dumps(receipt_doc, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    return info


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


def probe_version(info, argv_tail, scratch=None):
    if not info["available"]:
        return info
    result = run_process([*info.get("argv_prefix", [info["path"]]), *argv_tail], HERE, 15, scratch=scratch)
    text = (result["stdout"] or result["stderr"]).decode(errors="replace").strip().splitlines()
    info["version"] = text[0].strip()[:120] if text else None
    if result["exit_code"] not in (0, None):
        info["note"] = f"version probe exit {result['exit_code']}"
    return info


def preflight(config, scratch=None):
    tools = {}
    for name, (_check, tail) in TOOL_SPECS.items():
        info = probe_version(discover(name, config), tail, scratch)
        minimum = SUPPORTED_VERSIONS.get(name)
        info["supported"] = f"{minimum[0]}.{minimum[1]}" if minimum else None
        info["compatible"] = version_compatible(name, info["version"]) if info["available"] else None
        tools[name] = info
    deepsec_paths = [discover("deepsec", config)]
    tools["deepsec"] = deepsec_paths[0]
    tools["git"] = probe_version(discover("git", config), ["--version"], scratch)
    return {"python": sys.version.split()[0], "platform": sys.platform, "tools": tools,
            "notes": ["OpenQodex documents macOS/Linux support; Windows behavior relies on recorded exit codes and artifacts.",
                      "Tool executables can be pinned through the operator config `executables` map."]}


def pinned_preflight(config, worker_policy):
    """Preflight shape for the restricted lane: versions pinned by policy.

    No host binary is probed; availability and compatibility come from the
    operator worker policy ``versions`` map, so a standalone ``preflight``
    against a restricted config never executes host-resolved tools.
    """
    pinned_versions = worker_policy.get("versions") if isinstance(worker_policy, dict) else None
    pinned_versions = pinned_versions if isinstance(pinned_versions, dict) else {}
    tools = {}
    for name in TOOL_SPECS:
        ver = pinned_versions.get(name)
        minimum = SUPPORTED_VERSIONS.get(name)
        tools[name] = {"name": name, "available": ver is not None, "path": None,
                       "version": ver,
                       "note": "pinned by worker policy (restricted lane; no host probe)",
                       "argv_prefix": executable_prefix(name, config),
                       "supported": f"{minimum[0]}.{minimum[1]}" if minimum else None,
                       "compatible": version_compatible(name, ver) if ver else None}
    for name in ("deepsec", "git"):
        ver = pinned_versions.get(name)
        tools[name] = {"name": name, "available": ver is not None, "path": None,
                       "version": ver,
                       "note": "pinned by worker policy (restricted lane; no host probe)",
                       "argv_prefix": executable_prefix(name, config)}
    return {"python": sys.version.split()[0], "platform": sys.platform, "tools": tools,
            "notes": ["restricted lane: tool versions pinned by worker policy; "
                      "no host probes executed."]}


def verifier_call(command, args, extra):
    argv = [sys.executable, str(VERIFIER), command, "--repo", str(args.repo), *extra]
    result = subprocess.run(argv, capture_output=True, text=True,
                            env=execution_policy.child_env(
                                os.environ, execution_policy.default_scratch(),
                                passthrough=("FAKE_GIT_",)))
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


def strict_inputs(config, repo, run_dir, source, root):
    """Check direct operator inputs before even running version probes."""
    inputs = {}
    pins = config.get("input_sha256", {})
    require(isinstance(pins, dict), "input_sha256 must be an object")
    script_suffixes = (".py", ".js", ".sh", ".cmd", ".bat", ".ps1")

    def section(name):
        value = config.get(name)
        return value if isinstance(value, dict) else {}

    def operator_file(value):
        require(isinstance(value, str) and value, "operator input paths must be non-empty strings")
        path = Path(value).resolve()
        require(Path(value).is_absolute() and (path.is_file() or path.is_dir()) and not path.is_relative_to(repo)
                and not path.is_relative_to(run_dir), f"expected external absolute operator file: {value}")
        digest = store.tree_sha256(path) if path.is_dir() else sha256_file(path)
        if value in pins or not (root and path.is_relative_to(root)):
            require(pins.get(value) == digest, f"missing or incorrect input_sha256 for {value}")
        inputs[str(path)] = digest

    for tool in ("semgrep", "gitleaks"):
        rules = section(tool).get("config")
        if rules:
            operator_file(rules)
    if (source / ".gitleaks.toml").exists():
        require(section("gitleaks").get("config"), "candidate .gitleaks.toml requires operator rules")
    commands = [executable_prefix(name, config) for name in config.get("executables", {})]
    for command in section("commands").values():
        argv = command.get("argv") if isinstance(command, dict) else command
        require(isinstance(argv, list), "strict commands require argv arrays")
        commands.append(argv)
    deepsec = section("providers").get("deepsec")
    commands.extend([section("supabase").get("schema_identity_command"),
                     deepsec.get("command") if isinstance(deepsec, dict) else None])
    for argv in commands:
        if not argv:
            continue
        require(isinstance(argv, list) and all(isinstance(arg, str) for arg in argv),
                "strict commands require argv string arrays")
        if argv[0] != sys.executable:
            operator_file(argv[0])
        for arg in argv[1:]:
            operand = arg.split("=", 1)[1] if arg.startswith("-") and "=" in arg else arg
            if operand.startswith("-"):
                continue
            if Path(operand).suffix.lower() in script_suffixes or Path(operand).is_file() \
                    or Path(operand).is_dir() or (source / operand).is_file():
                operator_file(operand)
    return inputs


def do_run(args):
    from scanners import Step, discard_copy, disposable_copy, execute_scanner, scanner_command, step_reusable, store_step, unavailable_step
    from providers import _job_error_step, run_ai_review, run_v5_review
    run_dir = Path(args.run_dir).resolve()
    config_path = getattr(args, "config", None)
    repo_candidate = Path(args.repo).resolve()
    if run_dir.is_relative_to(repo_candidate):
        if getattr(args, "strict", False):
            raise ValueError("strict execution requires the run directory outside the repository")
        probe = subprocess.run(["git", "-C", str(repo_candidate), "check-ignore", "-q",
                                run_dir.relative_to(repo_candidate).as_posix() + "/"],
                               capture_output=True, env=_child_env())
        if probe.returncode != 0:
            raise ValueError("run directory inside the repository must be gitignored "
                             "(add it to .gitignore) or moved outside the repository")
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "raw").mkdir(exist_ok=True)
    if getattr(args, "strict", False) and not config_path and (repo_candidate / "reviewgate.json").is_file():
        raise ValueError("strict execution requires an explicit operator --config; "
                         "candidate reviewgate.json is not trusted")
    strict = getattr(args, "strict", False)
    pin = getattr(args, "config_sha256", None)
    trusted = os.environ.get("REVIEWGATE_TRUSTED_CONFIG")
    root = Path(trusted).resolve() if trusted else None
    if strict:
        require(config_path, "strict execution requires an explicit operator --config")
        cfg = Path(config_path).resolve()
        require(pin or (root and cfg.is_relative_to(root) and not cfg.is_relative_to(repo_candidate)),
                "strict execution requires a --config-sha256 pin or external REVIEWGATE_TRUSTED_CONFIG")
    require(not pin or config_path, "--config-sha256 requires --config")
    config_source = "explicit" if config_path else "none"
    if not config_path and (repo_candidate / "reviewgate.json").is_file():
        config_path = str(repo_candidate / "reviewgate.json")
        config_source = "candidate-proposed"
    config, digest = store.gate.read_document(config_path) if config_path else ({}, None)
    require(not pin or digest == pin, "explicit --config digest does not match the --config-sha256 pin")
    _refuse_reserved_commands(config)
    v5_settings = _v5_settings(config)
    policy = execution_policy.policy_for(config) if v5_settings else {}
    worker_policy = None
    scratch_dir = None
    if v5_settings:
        require(config_source == "explicit",
                "v5 execution requires an explicit operator --config; "
                "auto-discovered configuration is never trusted")
        require(execution_policy.authorize(policy, "test"),
                "execution policy does not authorize test-level execution")
        scratch_dir = run_dir / "v5-scratch"
        scratch_dir.mkdir(parents=True, exist_ok=True)
        if v5_settings.get("execution") == "restricted":
            worker_policy = worker.policy_from_config(config)
            require(worker_policy is not None,
                    "restricted lane requires a worker policy with runtime and image")
            try:
                worker.validate_policy(worker_policy)
            except ValueError as error:
                raise ValueError(f"restricted lane worker policy invalid: {error}") from error
            _workspace.verify_bundle(v5_settings["bundle"], v5_settings["bundle_sha256"])
    plan_args = args
    if v5_settings and v5_settings.get("execution") == "restricted":
        import copy as _copy
        plan_args = _copy.copy(args)
        plan_args.repo = v5_settings["bundle"]
    plan, code = do_plan(plan_args, run_dir)
    if plan is None:
        return code
    repo = Path(args.repo).resolve()
    if v5_settings and v5_settings.get("execution") == "restricted":
        repo = Path(v5_settings["bundle"]).resolve()
        source = _workspace.materialize_bundle(v5_settings["bundle"], run_dir,
                                                 v5_settings["bundle_sha256"])
    else:
        source = _workspace.materialize(repo, plan, run_dir)
    budgets = config.get("budgets") or {}
    operator_config = config
    trusted_inputs = strict_inputs(config, repo, run_dir, source, root) if strict else {}
    if strict:
        # Keep PATH discovery out of candidate and disposable working directories.
        config = dict(config, executables=dict(config.get("executables", {})))
        for name in (*TOOL_SPECS, "git"):
            if name not in config["executables"] and (found_path := shutil.which(name)):
                path = Path(found_path).resolve()
                require(not path.is_relative_to(repo) and not path.is_relative_to(run_dir),
                        f"refusing candidate executable: {path}")
                config["executables"][name] = [str(path)]
    context_info = prepare_context({"repo": repo, "source": source, "run_dir": run_dir,
                                    "config": config, "plan": plan, "config_source": config_source,
                                    "config_path": config_path, "config_digest": digest,
                                    "config_pinned": bool(pin), "execution_policy": policy,
                                    "scratch_dir": scratch_dir, "worker": worker_policy})
    sched_mode = plan["mode"]
    if context_info and context_info.get("mode") in ("FAST", "STANDARD", "DEEP", "ARCHITECTURE"):
        order = ("FAST", "STANDARD", "DEEP", "ARCHITECTURE")
        sched_mode = max((plan["mode"], context_info["mode"]), key=order.index)
    if v5_settings and v5_settings.get("execution") == "restricted":
        found = pinned_preflight(config, worker_policy)
    else:
        found = preflight(config, scratch_dir)
    versions = {name: tool["version"] for name, tool in found["tools"].items()}
    commands_config = config.get("commands") or {}
    check_ids = list(plan["required_checks"])
    if sched_mode in ("STANDARD", "DEEP") or (sched_mode == "ARCHITECTURE" and plan["mode"] != "ARCHITECTURE"):
        for check_id in plan["suggested_checks"]:
            tool_name, _argv, _parser = scanner_command(check_id, {"config": config, "versions": versions,
                                                                   "repo": repo, "source": source,
                                                                   "raw_dir": run_dir / "raw"})
            if check_id not in check_ids and (tool_name or check_id in commands_config):
                check_ids.append(check_id)
    config_sha256 = store.gate.fingerprint([digest, trusted_inputs, getattr(args, "authorize_deepsec", False)])
    ctx = {"repo": repo, "source": source, "run_dir": run_dir, "raw_dir": run_dir / "raw", "config": config,
           "versions": versions, "plan": plan, "timeout": int(budgets.get("tool_timeout_seconds", 600)),
           "ai_timeout": int(budgets.get("ai_timeout_seconds", 1800)), "config_sha256": config_sha256,
           "implementation_sha256": implementation_fingerprint(),
           "ruleset_sha256s": ruleset_sha256s(config, repo, source),
           "canonical": True, "verify_after": True,
           "packet_sha256": (context_info or {}).get("sha256"),
           "execution_policy": (policy if v5_settings else None),
           "scratch_dir": scratch_dir, "worker": worker_policy}
    state = load_json(run_dir / "state.json")
    manifest = state.get("execution_manifest") or {}
    previous = {key: step for key, step in state["steps"].items()
                if step.get("id") == key and manifest.get(key) == store.manifest_entry(step)}
    state["steps"] = {}
    state.pop("last_readiness", None)
    state["execution_manifest"] = None
    state["config_sha256"] = config_sha256
    state["config_source"] = config_source
    state["trusted_inputs"] = trusted_inputs
    state["config_file_sha256"] = digest
    if context_info:
        state["v5_context"] = {**context_info, "graph_reference": "context/graph-receipt.json",
                               "policy_id": plan.get("policy_id")}
        state["reviews_ingested"] = [r for r in state.get("reviews_ingested", [])
                                      if r.get("packet_sha256") == context_info["sha256"]]
    else:
        state.pop("v5_context", None)
        state["reviews_ingested"] = [r for r in state.get("reviews_ingested", [])
                                      if not r.get("packet_sha256")]
    state.pop("attestation_verified", None)
    write_json(run_dir / "state.json", state)
    (run_dir / "report.json").unlink(missing_ok=True)
    import run_guard
    run_guard.invalidate_final(run_dir)
    notes = []
    for check_id in check_ids:
        if check_id in routing.RESERVED_CHECKS:
            notes.append(f"reserved check {check_id} deferred to attestation evaluation")
            continue
        existing = previous.get(check_id)
        if existing and step_reusable(existing, ctx):
            state["steps"][check_id] = existing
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
        if getattr(args, "authorize_deepsec", False) and deepsec_cfg.get("command"):
            ai_jobs.append("deepsec")
        else:
            note = "deepsec not run: requires operator command config and --authorize-deepsec"
            notes.append(note)
            state["steps"]["review:deepsec"] = unavailable_step("review:deepsec", note, ctx)
    v5_jobs = []
    _v5_cfg = config.get("v5") if isinstance(config.get("v5"), dict) else {}
    _adapters_allowed = (v5_settings is not None and config_source == "explicit"
                         and v5_settings.get("execution") != "restricted")
    if _v5_cfg.get("adapters") and not _adapters_allowed:
        notes.append("v5 adapters skipped: requires v5 enabled with explicit operator config and non-restricted execution")
    _adapter_cfgs = (_v5_cfg.get("adapters") or []) if _adapters_allowed else []
    if _adapter_cfgs:
        import hashlib as _hashlib
        import json as _json
        import re as _re
        import model_adapter as _model_adapter
        _packet_obj = None
        _packet_path = run_dir / "context" / "packet.json"
        if _packet_path.is_file():
            try:
                _packet_obj = _json.loads(_packet_path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                _packet_obj = None
        if isinstance(_packet_obj, dict) and ctx.get("packet_sha256"):
            _sha = _hashlib.sha256(_model_adapter._canonical(_packet_obj)).hexdigest()
            if _sha != ctx["packet_sha256"]:
                notes.append("v5 adapter packet sha mismatch; using synthetic packet")
                _packet_obj = None
        elif isinstance(_packet_obj, dict):
            notes.append("v5 adapter packet unverified (no pinned packet sha); using synthetic packet")
            _packet_obj = None
        if not isinstance(_packet_obj, dict):
            _packet_obj = {"version": 1, "plan_id": plan.get("plan_id"), "snapshot_id": plan.get("snapshot_id"),
                           "mode": plan.get("mode"), "signals": sorted(plan.get("surfaces") or []),
                           "graph_status": "unavailable", "graph_version": None,
                           "inventory_sha256": plan.get("snapshot_id"), "anchors": [], "edges": [],
                           "excerpts": [], "omissions": ["no explicit context packet"]}
        if not isinstance(_adapter_cfgs, list):
            notes.append("v5 adapters config must be a list; skipped")
            _adapter_cfgs = []
        _seen_roles = set()
        for _entry in _adapter_cfgs:
            if not isinstance(_entry, dict):
                notes.append("v5 adapter entry must be an object; skipped")
                continue
            _role = _entry.get("role")
            _kind = _entry.get("kind")
            _model = _entry.get("model")
            _command = _entry.get("command")
            if not isinstance(_role, str) or not _re.fullmatch(r"[a-z0-9][a-z0-9_-]*", _role):
                notes.append("v5 adapter role invalid; skipped")
                continue
            if _role in _seen_roles or _role in ("openqodex", "deepsec"):
                notes.append(f"v5 adapter {_role} duplicate or reserved AI role; skipped")
                continue
            if _kind not in _model_adapter.ADAPTER_KINDS:
                notes.append(f"v5 adapter {_role} kind invalid; skipped")
                continue
            if not isinstance(_model, str) or not _model:
                notes.append(f"v5 adapter {_role} model missing; skipped")
                continue
            if not isinstance(_command, list) or not _command or any(not isinstance(p, str) or not p for p in _command):
                notes.append(f"v5 adapter {_role} command missing; skipped")
                continue
            _seen_roles.add(_role)
            _job = {"job_id": f"v5-{_role}", "role": _role, "kind": _kind,
                    "provider": _entry.get("provider") or Path(_command[0]).name, "model": _model,
                    "effort": _entry.get("effort"), "level": _entry.get("level") or "test",
                    "consent": _entry.get("consent") is True, "remote": _entry.get("remote") is True,
                    "destination": _entry.get("destination"),
                    "policy": _entry.get("policy") or ctx.get("execution_policy") or {},
                    "max_tokens": _entry.get("max_tokens"),
                    "timeout_seconds": _entry.get("timeout_seconds") or ctx.get("ai_timeout") or 120,
                    "attempts": 0, "model_revision": _entry.get("model_revision"),
                    "approval_id": _entry.get("approval_id"), "command": list(_command)}
            try:
                _prompt_sha = _hashlib.sha256(_model_adapter.request(_job, _packet_obj)).hexdigest()
            except ValueError:
                _prompt_sha = _hashlib.sha256(_model_adapter._canonical(_packet_obj)).hexdigest()
            _command_sha = _hashlib.sha256(_json.dumps(list(_command), sort_keys=True, separators=(",", ":")).encode()).hexdigest()

            def _bridge(raw, kind, timeout, _command=tuple(_command), _model=_model, _job_id=_job["job_id"], _source=str(source)):
                try:
                    _proc = subprocess.run(list(_command), input=raw, capture_output=True, timeout=timeout, env=_child_env(scratch=scratch_dir), cwd=_source)
                except subprocess.TimeoutExpired as _e:
                    raise TimeoutError(str(_e)) from _e
                if _proc.returncode != 0 and not _proc.stdout:
                    raise OSError(f"adapter bridge exited {_proc.returncode}")
                _meta = {"provider": Path(_command[0]).name, "model": _model, "session_id": f"cli:{_job_id}"}
                return {"data": _proc.stdout, "meta": _meta}

            _step_id = f"review:{_role}"
            _existing = previous.get(_step_id)
            _existing_binding = {}
            if isinstance(_existing, dict):
                _existing_binding = ((_existing.get("data") or {}).get("v5_binding") or _existing.get("v5_binding") or {})
                if not isinstance(_existing_binding, dict):
                    _existing_binding = {}
            _probe_ctx = dict(ctx)
            _probe_ctx["v5_binding"] = {"role": _role, "model": _model,
                                        "model_revision": _entry.get("model_revision") or _model,
                                        "prompt_sha256": _prompt_sha,
                                        "approval_id": _entry.get("approval_id") or _entry.get("destination") or "",
                                        "provider": _existing_binding.get("provider"),
                                        "session_id": _existing_binding.get("session_id"),
                                        "command_sha256": _command_sha}
            _probe_ctx["versions"] = {**versions, "review-v5": _model}
            if _existing and step_reusable(_existing, _probe_ctx):
                state["steps"][_step_id] = _existing
                notes.append(f"reused completed step {_step_id}")
            else:
                v5_jobs.append((_role, _job, _bridge, _packet_obj))
    reusable_jobs = []
    for kind in ai_jobs:
        existing = previous.get(f"review:{kind}")
        if existing and step_reusable(existing, ctx):
            state["steps"][f"review:{kind}"] = existing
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
    if v5_jobs:
        # Bridges execute in the shared materialized source (the per-job
        # disposable copy is made inside providers), so run them
        # sequentially and verify the shared source after each bridge.
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            futures = {pool.submit(run_v5_review, job, ctx, bridge, pkt): role for role, job, bridge, pkt in v5_jobs}
            for future in concurrent.futures.as_completed(futures):
                _role = futures[future]
                state["steps"][f"review:{_role}"] = future.result()
                write_json(run_dir / "state.json", state)
                try:
                    _workspace.verify_workspace(repo, plan, source)
                except ValueError as error:
                    _step = state["steps"][f"review:{_role}"]
                    if isinstance(_step, dict):
                        _step.setdefault("data", {})["outcome"] = "error"
                        _step["data"]["status_note"] = f"v5 bridge mutated shared source: {error}"
                    write_json(run_dir / "state.json", state)
    _v5_cfg = config.get("v5") if isinstance(config, dict) else None
    _adapters = (_v5_cfg.get("adapters") if isinstance(_v5_cfg, dict) else None) or []
    _has_challenger = (any(isinstance(_e, dict) and _e.get("role") == "challenger" for _e in _adapters)
                       if isinstance(_adapters, list) else False)
    if not _has_challenger:
        _material_keys = set()
        _steps = state.get("steps") if isinstance(state, dict) else None
        if isinstance(_steps, dict):
            for _step in _steps.values():
                if not isinstance(_step, dict):
                    continue
                _found = _step.get("findings") or ((_step.get("data") or {}).get("findings")
                                                    if isinstance(_step.get("data"), dict) else None) or []
                if not isinstance(_found, list):
                    continue
                for _f in _found:
                    if _findings.is_material(_f):
                        _fp = _f.get("fingerprint") if isinstance(_f, dict) else None
                        _material_keys.add(_fp.strip() if isinstance(_fp, str) and _fp.strip() else id(_f))
        if _material_keys:
            notes.append(f"{len(_material_keys)} material finding(s) without a challenger adapter; challenge unresolved")
    state["notes"] = notes
    state["preflight"] = found
    write_json(run_dir / "state.json", state)
    try:
        _workspace.verify_workspace(repo, plan, source)
    except ValueError as error:
        print(f"review: final workspace integrity check failed: {error}", file=sys.stderr)
        return 2
    if strict:
        require(strict_inputs(operator_config, repo, run_dir, source, root) == trusted_inputs, "operator inputs changed")
    require(ctx["ruleset_sha256s"] == ruleset_sha256s(config, repo, source),
            "rules changed during execution")
    _v5_eval = store.evaluate_v5(plan, state, run_dir)
    if _v5_eval:
        state["v5_evaluation"] = _v5_eval
    else:
        state.pop("v5_evaluation", None)
    state["execution_manifest"] = store.execution_manifest(plan, state)
    write_json(run_dir / "state.json", state)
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
