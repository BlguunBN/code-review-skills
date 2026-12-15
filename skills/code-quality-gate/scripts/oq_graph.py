#!/usr/bin/env python3
"""Bounded adapter for qualified OpenQodex code graph JSON queries.

The graph is advisory evidence. It is accepted only when the executable,
response schema, generation and copied source inventories match the qualified
contract for that exact OpenQodex version.
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import threading
import time
import uuid

HERE = Path(__file__).resolve().parent
MAX_CHANGED_SYMBOLS = 12
MAX_ITEMS_PER_QUERY = 20
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_TOTAL_SECONDS = 30.0
MAX_PAGES_PER_QUERY = 20

# The installed production policy is intentionally closed until a graph
# generation can be observed and bound on a supported filesystem. Captured
# command/response evidence lives in evals/fixtures/oq/contract.json.
CONTRACTS = {
    "0.29.0": {
        "enabled": False,
        "disabled_reason": (
            "OpenQodex 0.29.0 returned graph.generation=null for every captured query; "
            "the synthetic Windows run reported EPERM fchmod and used an in-memory graph"
        ),
        "apiVersion": 1,
        "modelVersion": 3,
        "operations": ["callers", "tests", "impact", "changes", "status", "capabilities"],
        "generation_field": "graph.generation",
        "observed_generation": None,
    },
}


class GraphError(ValueError):
    def __init__(self, message, *, identity=False):
        super().__init__(message)
        self.identity = identity


def validate_generation(expected, actual):
    if not isinstance(expected, str) or not expected.strip():
        raise ValueError("expected graph generation is empty")
    if not isinstance(actual, str) or not actual.strip():
        raise ValueError("observed graph generation is empty")
    if expected != actual:
        raise ValueError("graph generation changed during collection")
    return None


def bounded_invoke(argv, cwd, timeout, scratch=None, worker=None):
    """Run a graph command with concurrent pipe drains and a combined 1 MiB cap.

    When a worker policy is supplied the command runs inside the isolated
    worker lane instead of on the host; an unavailable worker is reported,
    never fallen back to a host process.
    """
    if worker is not None:
        import worker as worker_module

        def unavailable(message):
            return {"exit_code": None, "stdout": b"", "stderr": message.encode("utf-8"),
                    "seconds": 0.0, "error": message}

        if not scratch:
            return unavailable("worker scratch unavailable")
        bundle = worker.get("bundle") if isinstance(worker, dict) else None
        if not bundle:
            return unavailable("worker bundle unavailable")
        try:
            budget = int(timeout)
        except (TypeError, ValueError):
            return unavailable("worker timeout unavailable")
        tools = [str(argv[0])] if argv and Path(str(argv[0])).is_absolute() else []
        cwd_text = str(cwd)
        command = []
        for part in argv:
            text = str(part)
            if cwd_text and text == cwd_text:
                text = "/candidate"
            elif cwd_text and text.startswith(cwd_text + "/"):
                text = "/candidate/" + text[len(cwd_text) + 1:]
            elif cwd_text and text.startswith(cwd_text + "\\"):
                text = "/candidate/" + text[len(cwd_text) + 1:].replace("\\", "/")
            command.append(text)
        job = {"id": "graph", "kind": "execute", "bundle": str(bundle),
               "tools": tools, "scratch": str(scratch),
               "command": command, "timeout": max(1, budget)}
        # The inner command runs with the worker entrypoint as its working
        # directory context; the bundle is mounted read-only at /candidate.
        # cwd is deliberately not used as a mount fallback: an absent
        # scratch or bundle fails closed instead of mounting host trees.
        try:
            result = worker_module.execute(job, worker)
        except KeyboardInterrupt:
            raise
        except Exception as error:  # noqa: BLE001 - fail closed as unavailable
            return unavailable(f"worker invocation failed: {error}")
        return {"exit_code": result["exit_code"], "stdout": result["stdout"],
                "stderr": result["stderr"], "seconds": result["seconds"],
                "error": result["error"]}
    from runners import _child_env, _kill_group

    started = time.monotonic()
    kwargs = {"cwd": str(cwd), "stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE,
              "stderr": subprocess.PIPE, "env": _child_env(scratch=scratch)}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs["start_new_session"] = True
    try:
        process = subprocess.Popen(list(argv), **kwargs)
    except (FileNotFoundError, PermissionError, OSError, TypeError, ValueError) as error:
        return {"exit_code": None, "stdout": b"", "stderr": str(error).encode(),
                "seconds": round(time.monotonic() - started, 3), "error": "missing"}

    output = {"stdout": [], "stderr": []}
    output_size = 0
    lock = threading.Lock()
    overflow = threading.Event()

    def drain(name, pipe):
        nonlocal output_size
        try:
            while True:
                chunk = pipe.read(65536)
                if not chunk:
                    return
                with lock:
                    remaining = MAX_RESPONSE_BYTES - output_size
                    if remaining > 0:
                        output[name].append(chunk[:remaining])
                        output_size += min(len(chunk), remaining)
                    if len(chunk) > remaining:
                        overflow.set()
                        return
        except (OSError, ValueError):
            return

    readers = [threading.Thread(target=drain, args=("stdout", process.stdout), daemon=True),
               threading.Thread(target=drain, args=("stderr", process.stderr), daemon=True)]
    for reader in readers:
        reader.start()

    deadline = started + max(0.0, float(timeout))
    error = None
    while process.poll() is None:
        if overflow.is_set():
            error = "output_limit"
            _kill_group(process)
            break
        if time.monotonic() >= deadline:
            error = "timeout"
            _kill_group(process)
            break
        time.sleep(0.01)
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        _kill_group(process)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            error = error or "timeout"
    for reader in readers:
        reader.join(timeout=2)
    for pipe in (process.stdout, process.stderr):
        if pipe is not None:
            try:
                pipe.close()
            except OSError:
                pass
    if overflow.is_set():
        error = "output_limit"
    stdout = b"".join(output["stdout"])
    stderr = b"".join(output["stderr"])
    return {"exit_code": None if error else process.returncode, "stdout": stdout, "stderr": stderr,
            "seconds": round(time.monotonic() - started, 3), "error": error}


def _coverage(status, version=None, *, qualified=False, languages=None, omissions_count=0):
    return {"status": status, "qualified": bool(qualified),
            "contract_version": version, "languages": list(sorted(set(languages or []))),
            "omissions_count": int(omissions_count)}


def _unavailable(reason, version=None, *, inventory_sha256=None, omissions=None,
                 languages=None):
    omissions_list = list(omissions or []) + [{"reason": str(reason)}]
    return {"status": "unavailable", "version": version, "generation": None,
            "inventory_sha256": inventory_sha256, "edges": [],
            "omissions": omissions_list,
            "coverage": _coverage("unavailable", version, languages=languages,
                                  omissions_count=len(omissions_list))}


def _remaining(deadline):
    return max(0.0, min(MAX_TOTAL_SECONDS, deadline - time.monotonic()))


def _invoke(invoke, argv, cwd, deadline, *, check=None):
    timeout = _remaining(deadline)
    if timeout <= 0:
        raise GraphError("30 second graph collection budget exhausted")
    try:
        result = invoke(argv, cwd, timeout)
    except (OSError, subprocess.SubprocessError) as error:
        raise GraphError(f"graph invocation failed: {error}") from error
    finally:
        if check is not None:
            try:
                check()
            except (ValueError, OSError) as error:
                raise GraphError(f"verified graph inventory changed: {error}", identity=True) from error
    if not isinstance(result, dict):
        raise GraphError("graph invoker returned an unsupported result")
    error = result.get("error")
    if error:
        raise GraphError(f"graph command {error}")
    stdout, stderr = result.get("stdout", b""), result.get("stderr", b"")
    if not isinstance(stdout, bytes) or not isinstance(stderr, bytes):
        raise GraphError("graph invoker returned non-byte output")
    if len(stdout) + len(stderr) > MAX_RESPONSE_BYTES:
        raise GraphError("graph response exceeds 1 MiB")
    if result.get("exit_code") != 0:
        raise GraphError(f"graph command exited with {result.get('exit_code')}")
    try:
        payload = json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise GraphError("graph command returned malformed JSON") from error
    if not isinstance(payload, dict):
        raise GraphError("graph command returned a non-object JSON response")
    return payload


def _check_response(payload, *, kind, generation=None, api_version=1):
    if payload.get("kind") != kind:
        raise GraphError(f"unsupported {kind} response kind", identity=True)
    if payload.get("apiVersion") != api_version:
        raise GraphError(f"unsupported graph API version: {payload.get('apiVersion')!r}", identity=True)
    if payload.get("error") is not None:
        raise GraphError(f"graph {kind} returned an error: {payload.get('error')}")
    if generation is not None:
        try:
            validate_generation(generation, _graph_generation(payload))
        except ValueError as error:
            raise GraphError(str(error), identity=True) from error
    items = payload.get("items")
    if not isinstance(items, list):
        raise GraphError(f"graph {kind} response has no items list", identity=True)
    # Ancillary per-item generation (contract.json generation_fields) must not
    # contradict the envelope generation when both are present.
    envelope_generation = _graph_generation(payload)
    if envelope_generation is not None and items and isinstance(items[0], dict):
        item_generation = items[0].get("generation")
        if item_generation is not None and item_generation != envelope_generation:
            raise GraphError("graph item generation does not match envelope generation", identity=True)
    return items


def _graph_generation(payload):
    graph = payload.get("graph")
    if not isinstance(graph, dict):
        return None
    value = graph.get("generation")
    if isinstance(value, str):
        return value
    return None


def _inventory_digest(root):
    from review_workspace import inventory
    encoded = json.dumps(inventory(root), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _check_graph_copy(ctx, path):
    from scanners import verify_graph_copy
    verify_graph_copy(ctx, path)


def _check_base_copy(path, base_sha, baseline):
    import review_workspace as workspace
    workspace.require(workspace.object_id(path, "HEAD") == base_sha, "base graph HEAD changed")
    workspace.require(_inventory_digest(path) == baseline, "base graph source inventory changed")


def _base_graph_copy(ctx, deadline=None):
    """Clone an exact pinned base commit into a unique disposable graph job."""
    import review_workspace as workspace
    from runners import _child_env
    from scanners import _reject_candidate_openqodex

    if deadline is None:
        deadline = time.monotonic() + MAX_TOTAL_SECONDS

    def git_run(argv):
        timeout = _remaining(deadline)
        if timeout <= 0:
            raise GraphError("30 second graph collection budget exhausted during base copy")
        try:
            return subprocess.run(argv, capture_output=True, check=False, timeout=timeout,
                                  stdin=subprocess.DEVNULL,
                                  env=_child_env(scratch=ctx.get("scratch_dir")))
        except subprocess.TimeoutExpired as error:
            raise GraphError("base graph copy command timed out") from error

    repo = Path(ctx["repo"]).resolve()
    run_dir = Path(ctx["run_dir"]).resolve()
    state = (ctx.get("plan") or {}).get("snapshot") or {}
    base_ref = state.get("base")
    if not isinstance(base_ref, str) or not base_ref:
        raise GraphError("review plan has no pinned base commit", identity=True)
    try:
        base_sha = workspace.object_id(repo, base_ref)
    except ValueError as error:
        raise GraphError(f"pinned base commit is unavailable: {error}", identity=True) from error

    jobs = run_dir / "jobs"
    jobs.mkdir(parents=True, exist_ok=True)
    target = jobs / f"graph-base-{uuid.uuid4().hex}"
    try:
        clone = git_run(["git", "clone", "--quiet", "--no-checkout", "--no-hardlinks",
                         str(repo), str(target)])
        workspace.require(clone.returncode == 0,
                          f"base graph clone failed: {clone.stderr.decode(errors='replace').strip()}")
        if workspace.git_rc(target, "cat-file", "-e", f"{base_sha}^{{commit}}") != 0:
            fetched = git_run(["git", "-C", str(target), "fetch", "--quiet", "--no-tags",
                               str(repo), base_sha])
            workspace.require(fetched.returncode == 0,
                              f"pinned base fetch failed: {fetched.stderr.decode(errors='replace').strip()}")
        workspace.git_bytes(target, "checkout", "--quiet", "--detach", base_sha)
        workspace.require(workspace.object_id(target, "HEAD") == base_sha,
                          "base graph checkout does not match the pinned commit")
        workspace.require(not workspace.git_bytes(target, "status", "--porcelain"),
                          "base graph checkout is not clean")
        _reject_candidate_openqodex(target)
        baseline = _inventory_digest(target)
        return target, base_sha, baseline
    except BaseException:
        from scanners import discard_copy
        discard_copy(ctx, target)
        raise


def _check_capabilities(payload, contract):
    items = _check_response(payload, kind="capabilities", api_version=contract.get("apiVersion", 1))
    if not items or not isinstance(items[0], dict):
        raise GraphError("graph capabilities response has no capability record", identity=True)
    actual = items[0]
    if actual.get("modelVersion") != contract.get("modelVersion"):
        raise GraphError("unsupported graph model version", identity=True)
    operations = actual.get("operations")
    if not isinstance(operations, list) or not set(contract.get("operations", ())).issubset(operations):
        raise GraphError("required graph operations are unsupported", identity=True)
    languages = actual.get("languages")
    if isinstance(languages, list) and all(isinstance(item, str) and item.strip() for item in languages):
        return [item.strip() for item in languages]
    return []


def _build_generation(invoke, prefix, root, deadline, *, check=None):
    build = _invoke(invoke, [*prefix, "graph", "build", "--full", "--json", "--cwd", str(root)],
                    root, deadline, check=check)
    _check_response(build, kind="status")
    built = _graph_generation(build)
    if not built:
        raise GraphError("graph build did not return a stable generation", identity=True)
    status = _invoke(invoke, [*prefix, "graph", "status", "--json", "--cwd", str(root)],
                     root, deadline, check=check)
    _check_response(status, kind="status")
    try:
        validate_generation(built, _graph_generation(status))
    except ValueError as error:
        raise GraphError(str(error), identity=True) from error
    return built


def _query_pages(invoke, prefix, root, question, target, file_path, generation, deadline, *, check=None):
    items = []
    omissions = []
    cursor = None
    seen_cursors = set()
    page_count = 0
    while len(items) < MAX_ITEMS_PER_QUERY:
        page_count += 1
        if page_count > MAX_PAGES_PER_QUERY:
            omissions.append({"question": question, "target": target,
                              "reason": f"query page limit {MAX_PAGES_PER_QUERY} reached"})
            break
        limit = min(MAX_ITEMS_PER_QUERY - len(items), MAX_ITEMS_PER_QUERY)
        argv = [*prefix, "graph", question, target]
        if file_path:
            argv.extend(["--file", file_path])
        if question == "callers":
            argv.extend(["--depth", "1"])
        argv.extend(["--limit", str(limit)])
        if cursor:
            argv.extend(["--cursor", cursor])
        argv.extend(["--generation", generation, "--json", "--cwd", str(root)])
        payload = _invoke(invoke, argv, root, deadline, check=check)
        page = _check_response(payload, kind=question, generation=generation)
        if len(page) > limit:
            omissions.append({"question": question, "target": target,
                              "reason": "graph returned more items than the requested limit"})
        items.extend({"payload": payload, "item": item} for item in page[:limit])
        truncated = payload.get("truncated")
        if not isinstance(truncated, dict):
            # Absent/invalid truncation metadata cannot prove the list is
            # complete (captured 0.29.0 responses omit the field entirely).
            omissions.append({"question": question, "target": target, "reason": "invalid truncation metadata"})
            break
        if payload.get("listIncomplete"):
            omissions.append({"question": question, "target": target, "reason": "graph reports an incomplete list"})
        next_cursor = truncated.get("cursor")
        if next_cursor is not None and (not isinstance(next_cursor, str) or not next_cursor):
            omissions.append({"question": question, "target": target, "reason": "invalid graph cursor"})
            break
        if truncated.get("by"):
            omissions.append({"question": question, "target": target, "reason": f"graph truncated by {truncated['by']}"})
            break
        if not next_cursor:
            omitted = truncated.get("omitted")
            if type(omitted) is int and omitted > 0:
                omissions.append({"question": question, "target": target,
                                  "reason": f"graph omitted {omitted} results"})
            break
        if next_cursor in seen_cursors or next_cursor == cursor:
            omissions.append({"question": question, "target": target, "reason": "repeated graph cursor"})
            break
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    else:
        omissions.append({"question": question, "target": target,
                          "reason": f"query item limit {MAX_ITEMS_PER_QUERY} reached"})
    return items, omissions


def _node_id(value):
    if not isinstance(value, str):
        return None, None
    match = re.match(r"^(?P<path>.+?)#.+?@(?P<line>\d+):\d+$", value)
    if not match:
        return None, None
    return match.group("path"), int(match.group("line"))


def _safe_endpoint(root, value, line):
    if not isinstance(value, str) or type(line) is not int or line < 1:
        return None
    normalized = value.replace("\\", "/")
    relative = PurePosixPath(normalized)
    if relative.is_absolute() or any(part in ("", ".", "..") for part in relative.parts):
        return None
    # Metadata trees are excluded from the verified source inventory; a graph
    # edge into them proves nothing about reviewed source.
    if relative.parts and relative.parts[0] in (".git", ".openqodex"):
        return None
    path = root.joinpath(*relative.parts)
    try:
        resolved_root = root.resolve()
        resolved = path.resolve()
        if not resolved.is_relative_to(resolved_root) or not resolved.is_file():
            return None
        with resolved.open("r", encoding="utf-8", errors="replace") as source:
            if line > sum(1 for _ in source):
                return None
    except (OSError, ValueError):
        return None
    return relative.as_posix()


def _edge(raw, payload, root):
    if not isinstance(raw, dict):
        return None
    site = raw.get("site") if isinstance(raw.get("site"), dict) else {}
    target = payload.get("target") if isinstance(payload.get("target"), dict) else {}
    from_id_path, from_id_line = _node_id(raw.get("from"))
    to_id_path, to_id_line = _node_id(raw.get("to"))
    from_path = site.get("file") or from_id_path
    from_line = site.get("line") or from_id_line
    # Site metadata fixes the call-site line; it must not relocate the caller
    # to a different file than the node identity claims.
    if isinstance(site.get("file"), str) and site["file"] and from_id_path and site["file"].replace("\\", "/") != from_id_path.replace("\\", "/"):
        return None
    if raw.get("to") == target.get("id"):
        # Target metadata must agree with the node identity when both are present.
        if isinstance(target.get("file"), str) and target["file"] and to_id_path and target["file"].replace("\\", "/") != to_id_path.replace("\\", "/"):
            return None
        if type(target.get("line")) is int and to_id_line is not None and target["line"] != to_id_line:
            return None
        to_path = target.get("file") or to_id_path
        to_line = target.get("line") or to_id_line
    else:
        to_path = to_id_path or (raw.get("to") if isinstance(raw.get("to"), str) else None)
        to_line = to_id_line
    # A present tier is authoritative; a weaker tier cannot be upgraded by a
    # separate confidence field.
    if "tier" in site:
        confidence = site.get("tier")
    else:
        confidence = raw.get("confidence")
    if confidence not in ("certain", "likely"):
        return None
    from_path = _safe_endpoint(root, from_path, from_line)
    to_path = _safe_endpoint(root, to_path, to_line)
    if not from_path or not to_path:
        return None
    kind = raw.get("kind")
    if not isinstance(kind, str) or not kind:
        return None
    return {"kind": kind, "from_path": from_path, "from_line": from_line,
            "to_path": to_path, "to_line": to_line, "confidence": confidence}


def _edges_from(question, payload, items, root):
    edges = []
    omissions = []
    for item in items:
        candidates = []
        if isinstance(item, dict) and isinstance(item.get("hops"), list):
            candidates.extend(item["hops"])
            if not candidates:
                omissions.append({"question": question, "reason": "graph item has no hops"})
        elif isinstance(item, dict):
            candidates.append(item)
        else:
            omissions.append({"question": question, "reason": "unsupported or malformed graph item"})
        if len(candidates) > MAX_ITEMS_PER_QUERY:
            omissions.append({"question": question,
                              "reason": f"graph item exceeds {MAX_ITEMS_PER_QUERY} hop limit"})
            candidates = candidates[:MAX_ITEMS_PER_QUERY]
        for raw in candidates:
            # Depth is requested as 1 for callers; deeper returned edges are
            # outside the qualified contract and prove nothing here.
            if question == "callers" and isinstance(raw, dict) and raw.get("depth") != 1:
                omissions.append({"question": question, "reason": "graph edge depth exceeds 1"})
                continue
            edge = _edge(raw, payload, root)
            if edge is None:
                omissions.append({"question": question, "reason": "unsupported or invalid edge endpoint"})
            else:
                edges.append(edge)
    if question == "tests" and payload.get("leads"):
        omissions.append({"question": "tests", "reason": "OpenQodex returned unverified test leads"})
    unknown = payload.get("unknown")
    if isinstance(unknown, dict) and unknown.get("floor"):
        omissions.append({"question": question, "reason": "graph reports an unknown coverage floor"})
    return edges, omissions


def _changed_symbols(items):
    symbols = []
    dropped = 0
    seen = set()
    for item in items:
        if not isinstance(item, dict):
            dropped += 1
            continue
        name, path = item.get("name"), item.get("file")
        line = item.get("startLine") or item.get("line") or 1
        symbol_type = item.get("type")
        if (not isinstance(name, str) or not name or not isinstance(path, str) or not path
                or type(line) is not int or line < 1
                or (symbol_type is not None and not isinstance(symbol_type, str))):
            dropped += 1
            continue
        key = (symbol_type, name, path, line)
        if key in seen:
            continue
        seen.add(key)
        symbols.append({"type": symbol_type, "name": name, "file": path, "line": line})
    return symbols, dropped


def collect(ctx, invoke=None):
    """Collect bounded code graph edges from an exact verified review snapshot."""
    from runners import executable_prefix
    from scanners import discard_copy, graph_copy

    if invoke is None:
        _worker = ctx.get("worker")
        _scratch = ctx.get("scratch_dir")
        invoke = lambda argv, cwd, timeout: bounded_invoke(
            argv, cwd, timeout, scratch=_scratch, worker=_worker)
    config = ctx.get("config") or {}
    prefix = executable_prefix("openqodex", config)
    if not prefix:
        return _unavailable("OpenQodex executable prefix is empty")
    deadline = time.monotonic() + MAX_TOTAL_SECONDS
    languages = []
    try:
        version_timeout = _remaining(deadline)
        if version_timeout <= 0:
            return _unavailable("30 second graph collection budget exhausted before version probe")
        try:
            version_response = invoke([*prefix, "--version"], HERE, version_timeout)
        except (OSError, subprocess.SubprocessError) as error:
            return _unavailable(f"OpenQodex version probe failed: {error}")
        if not isinstance(version_response, dict) or version_response.get("error"):
            return _unavailable("OpenQodex binary is missing or failed its version probe")
        if version_response.get("exit_code") != 0:
            return _unavailable("OpenQodex version probe failed")
        version_output = version_response.get("stdout", b"")
        version_error = version_response.get("stderr", b"")
        if not isinstance(version_output, bytes) or not isinstance(version_error, bytes):
            return _unavailable("OpenQodex version probe returned non-byte output")
        if len(version_output) + len(version_error) > MAX_RESPONSE_BYTES:
            return _unavailable("OpenQodex version response exceeds 1 MiB")
        version_text = version_output.decode("utf-8", errors="replace").strip()
        version = version_text.splitlines()[0].strip() if version_text else None
        if not version:
            return _unavailable("OpenQodex version output is empty")
        contract = CONTRACTS.get(version)
        if not contract:
            return _unavailable(f"OpenQodex {version} has no qualified graph contract", version)
        if not contract.get("enabled"):
            return _unavailable(contract.get("disabled_reason") or "graph contract is disabled", version)

        state = (ctx.get("plan") or {}).get("snapshot") or {}
        base_ref = state.get("base")
        if not base_ref:
            return _unavailable("review plan has no pinned base commit", version)
        candidate = graph_copy(ctx)
        candidate_digest = None
        edges = []
        omissions = []
        base_path = None
        base_generation = None
        try:
            # Digest inside the disposable-copy guard so a failure here cannot
            # leak the candidate copy.
            candidate_digest = _inventory_digest(candidate)
            try:
                caps = _invoke(invoke, [*prefix, "graph", "capabilities", "--json", "--cwd", str(candidate)],
                               candidate, deadline, check=lambda: _check_graph_copy(ctx, candidate))
                languages = _check_capabilities(caps, contract)
                caps_generation = _graph_generation(caps)
                candidate_generation = _build_generation(
                    invoke, prefix, candidate, deadline, check=lambda: _check_graph_copy(ctx, candidate))
                if caps_generation is not None:
                    try:
                        validate_generation(candidate_generation, caps_generation)
                    except ValueError as error:
                        raise GraphError(str(error), identity=True) from error
                changes = _invoke(invoke, [*prefix, "graph", "changes", "--base", str(base_ref), "--limit",
                                          str(MAX_ITEMS_PER_QUERY), "--generation", candidate_generation,
                                          "--json", "--cwd", str(candidate)], candidate, deadline,
                                  check=lambda: _check_graph_copy(ctx, candidate))
                changed = _check_response(changes, kind="changes", generation=candidate_generation)
                changes_truncated = changes.get("truncated")
                if (not isinstance(changes_truncated, dict) or changes_truncated.get("by")
                        or changes_truncated.get("cursor") or changes.get("listIncomplete")):
                    omissions.append({"question": "changes", "reason": "changed-symbol list is incomplete"})
                if len(changed) > MAX_ITEMS_PER_QUERY:
                    omissions.append({"question": "changes", "reason": "graph exceeded the 20 item response limit"})
                    changed = changed[:MAX_ITEMS_PER_QUERY]
                symbols, dropped_symbols = _changed_symbols(changed)
                if dropped_symbols:
                    omissions.append({"question": "changes",
                                      "reason": f"graph returned {dropped_symbols} malformed changed-symbol records"})
                if len(symbols) > MAX_CHANGED_SYMBOLS:
                    omissions.append({"question": "changes", "reason": f"changed-symbol limit {MAX_CHANGED_SYMBOLS} reached",
                                      "omitted": len(symbols) - MAX_CHANGED_SYMBOLS})
                    symbols = symbols[:MAX_CHANGED_SYMBOLS]

                removed = [symbol for symbol in symbols if symbol["type"] == "removed"]
                if removed:
                    base_path, base_sha, base_inventory = _base_graph_copy(ctx, deadline)
                    base_check = lambda: _check_base_copy(base_path, base_sha, base_inventory)
                    base_generation = _build_generation(invoke, prefix, base_path, deadline, check=base_check)
                    if base_generation == candidate_generation:
                        raise GraphError("base and candidate graph generations are not distinct", identity=True)
                    _check_base_copy(base_path, base_sha, base_inventory)

                for symbol in symbols:
                    tree = base_path if symbol["type"] == "removed" else candidate
                    generation = base_generation if symbol["type"] == "removed" else candidate_generation
                    if tree is None or generation is None:
                        # Defensive: a removed symbol with no built base is
                        # unreachable today (base build failure is an identity
                        # failure above), but never credit unknown base edges.
                        omissions.append({"question": "callers", "symbol": symbol["name"],
                                          "reason": "base_callers_unknown"})
                        continue
                    for question in ("callers", "tests", "impact"):
                        try:
                            page_items, page_omissions = _query_pages(
                                invoke, prefix, tree, question, symbol["name"], symbol["file"],
                                generation, deadline,
                                check=(base_check if symbol["type"] == "removed" else
                                       (lambda: _check_graph_copy(ctx, candidate))))
                            omissions.extend(page_omissions)
                            response_root = tree
                            # The query page parser needs each response envelope for target/location
                            # metadata, so invoke one bounded response at a time in _query_pages.
                            for page in page_items:
                                edge, edge_omissions = _edges_from(question, page["payload"],
                                                                  [page["item"]], response_root)
                                edges.extend(edge)
                                omissions.extend(edge_omissions)
                        except GraphError as error:
                            if error.identity:
                                raise
                            omissions.append({"question": question, "symbol": symbol["name"],
                                              "reason": str(error)})
                        _check_graph_copy(ctx, candidate)
                        if base_path is not None:
                            _check_base_copy(base_path, base_sha, base_inventory)
                _check_graph_copy(ctx, candidate)
                if base_path is not None:
                    _check_base_copy(base_path, base_sha, base_inventory)
            except GraphError as error:
                if error.identity:
                    raise
                failed = omissions + [{"reason": str(error)}]
                return {"status": "unavailable", "version": version, "generation": None,
                        "inventory_sha256": candidate_digest, "edges": [],
                        "omissions": failed,
                        "coverage": _coverage("unavailable", version, languages=languages,
                                              omissions_count=len(failed))}
            except (ValueError, OSError) as error:
                failed = omissions + [{"reason": f"verified graph copy failed: {error}"}]
                return {"status": "unavailable", "version": version, "generation": None,
                        "inventory_sha256": candidate_digest, "edges": [],
                        "omissions": failed,
                        "coverage": _coverage("unavailable", version, languages=languages,
                                              omissions_count=len(failed))}

            # A base generation is used only for old definitions; the public
            # result generation remains the candidate generation.
            result_status = "partial" if omissions else "complete"
            return {"status": result_status, "version": version, "generation": candidate_generation,
                    "inventory_sha256": candidate_digest, "edges": _dedupe_edges(edges),
                    "omissions": omissions,
                    "coverage": _coverage(result_status, version,
                                          qualified=result_status == "complete",
                                          languages=languages,
                                          omissions_count=len(omissions))}
        except GraphError as error:
            failed = omissions + [{"reason": str(error)}]
            return {"status": "unavailable", "version": version, "generation": None,
                    "inventory_sha256": candidate_digest, "edges": [],
                    "omissions": failed,
                    "coverage": _coverage("unavailable", version,
                                          languages=locals().get("languages"),
                                          omissions_count=len(failed))}
        finally:
            if base_path is not None:
                discard_copy(ctx, base_path)
            discard_copy(ctx, candidate)
    except (ValueError, OSError, KeyError) as error:
        return _unavailable(f"verified graph setup failed: {error}", locals().get("version"))


def _dedupe_edges(edges):
    best = {}
    for edge in edges:
        key = tuple(edge.get(name) for name in ("kind", "from_path", "from_line", "to_path", "to_line"))
        previous = best.get(key)
        if previous is None or (edge.get("confidence") == "certain" and previous.get("confidence") != "certain"):
            best[key] = edge
    return [best[key] for key in sorted(best)]
