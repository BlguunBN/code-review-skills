#!/usr/bin/env python3
"""Immutable execution workspace materialization. Requires Python 3.11 and Git.

Builds a detached copy of the exact planned candidate under the run
directory and verifies it against the plan snapshot before any scanner or
reviewer runs. A mismatch fails closed with ValueError. Stdlib only.
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git_bytes(root, *args, input_bytes=None):
    result = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *args],
                            input=input_bytes, capture_output=True, check=False)
    require(result.returncode == 0,
            f"Git {args[0]} failed in workspace: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def git_rc(root, *args):
    result = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *args],
                            capture_output=True, check=False)
    return result.returncode


def records(data):
    return data.rstrip(b"\0").split(b"\0") if data else []


def fingerprint(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(encoded).hexdigest()


def object_id(root, ref):
    return git_bytes(root, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()


def index_hash(root):
    return hashlib.sha256(git_bytes(root, "ls-files", "--stage", "-z")).hexdigest()


def diff_names(root, *extra):
    args = ("diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--ignore-submodules=none",
            "--name-only", "-z", *extra, "--")
    return set(records(git_bytes(root, *args)))


def plan_paths(root, state):
    base = state["base"]
    if state["scope"] == "committed":
        found = diff_names(root, base, state["head"])
    elif state["scope"] == "staged":
        found = diff_names(root, "--cached", base)
    else:
        found = diff_names(root, "--cached", base) | diff_names(root)
        found.update(records(git_bytes(root, "ls-files", "--others", "--exclude-standard", "-z")))
    return sorted(os.fsdecode(name) for name in found)


def working_fingerprint(root):
    root = Path(root).resolve()
    entries = [line.split(b"\t", 1) for line in records(git_bytes(root, "ls-files", "--stage", "-z"))]
    new_paths = set(records(git_bytes(root, "ls-files", "--others", "--exclude-standard", "-z")))
    content = []
    for name in sorted(new_paths | {name for _, name in entries}):
        relative = os.fsdecode(name)
        path = root / relative
        require(path.parent.resolve().is_relative_to(root), f"working path leaves the workspace: {relative}")
        if path.is_symlink():
            content.append((relative, "symlink", os.readlink(path)))
        elif path.is_file():
            with path.open("rb") as handle:
                content.append((relative, path.stat().st_mode & 0o111, hashlib.file_digest(handle, "sha256").hexdigest()))
        else:
            require(not path.exists(), f"unsupported working path in workspace: {relative}")
            content.append((relative, "absent"))
    return fingerprint(content)


def verify_workspace(repo, plan, workspace):
    state = plan["snapshot"]
    scope = state["scope"]
    require(object_id(workspace, "HEAD") == state["head"], "workspace HEAD does not match planned snapshot")
    ignored = git_bytes(workspace, "ls-files", "--others", "--ignored", "--exclude-standard", "-z")
    require(not ignored, "workspace contains ignored files outside the planned snapshot")
    for entry in records(git_bytes(Path(repo), "ls-files", "--stage", "-z")):
        text = entry.split(b"\t", 1)
        if len(text) == 2 and text[0].split(b" ")[0] == b"160000" and os.fsdecode(text[1]) in plan["paths"]:
            require(False, f"submodule path in candidate is unsupported: {os.fsdecode(text[1])}")
    if scope == "committed":
        require(not git_bytes(workspace, "status", "--porcelain"), "committed workspace is not clean")
    elif scope == "staged":
        require(index_hash(workspace) == state["index"], "workspace index does not match planned snapshot")
        require(git_rc(workspace, "diff", "--quiet") == 0,
                "staged workspace worktree content differs from the planned index")
    else:
        require(index_hash(workspace) == state["index"], "workspace index does not match planned snapshot")
        require(working_fingerprint(workspace) == state["working"],
                "workspace working content does not match planned snapshot")
    require(plan_paths(workspace, state) == plan["paths"], "workspace changed paths do not match planned snapshot")


def _confined_write_path(workspace, relative):
    workspace_resolved = Path(workspace).resolve()
    target = (workspace_resolved / relative).resolve()
    require(target.is_relative_to(workspace_resolved), f"workspace path escapes the workspace: {relative}")
    return target


def _write_blob(workspace, relative, data, executable):
    target = _confined_write_path(workspace, relative)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    os.chmod(target, 0o755 if executable else 0o644)


def _place_symlink(workspace, relative, link_target):
    target = _confined_write_path(workspace, relative)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink() or target.is_file():
        target.unlink()
    elif target.exists():
        require(False, f"cannot replace directory with symlink in workspace: {relative}")
    os.symlink(link_target, target)


def _index_entries(data):
    entries = []
    for line in records(data):
        meta, name = line.split(b"\t", 1)
        mode, sha, _stage = meta.split()
        entries.append((os.fsdecode(name), mode.decode(), sha.decode()))
    return entries


def _build(repo, plan, workspace):
    state = plan["snapshot"]
    scope = state["scope"]
    subprocess.run(["git", "clone", "--quiet", "--no-checkout", "--no-hardlinks", str(repo), str(workspace)],
                   check=True, capture_output=True)
    if scope == "committed":
        git_bytes(workspace, "checkout", "--quiet", "--detach", state["head"])
        return
    git_bytes(workspace, "update-ref", "--no-deref", "HEAD", state["head"])
    index_data = git_bytes(repo, "ls-files", "--stage", "-z")
    git_bytes(workspace, "update-index", "-z", "--index-info", input_bytes=index_data)
    entries = _index_entries(index_data)
    for relative, mode, sha in entries:
        if mode == "160000":
            continue
        blob = git_bytes(repo, "cat-file", "blob", sha)
        if mode == "120000":
            try:
                _place_symlink(workspace, relative, blob.decode("utf-8", errors="replace"))
                continue
            except OSError:
                pass
        _write_blob(workspace, relative, blob, bool(int(mode, 8) & 0o111))
    if scope == "working":
        tracked = {relative for relative, _mode, _sha in entries}
        untracked = {os.fsdecode(name) for name in records(
            git_bytes(repo, "ls-files", "--others", "--exclude-standard", "-z"))}
        for relative in sorted(tracked | untracked):
            live = Path(repo) / relative
            if live.is_symlink():
                _place_symlink(workspace, relative, os.readlink(live))
            elif live.is_file():
                target = _confined_write_path(workspace, relative)
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.is_symlink():
                    target.unlink()
                data = live.read_bytes()
                target.write_bytes(data)
                os.chmod(target, 0o755 if live.stat().st_mode & 0o111 else 0o644)
            elif live.exists():
                require(False, f"unsupported live path while materializing workspace: {relative}")
            else:
                target = _confined_write_path(workspace, relative)
                if target.is_symlink() or target.is_file():
                    target.unlink()


def materialize(repo, plan, run_dir):
    repo = Path(repo).resolve()
    run_dir = Path(run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    workspace = run_dir / "workspace"
    marker_path = run_dir / "workspace.json"
    marker = {"plan_id": plan["plan_id"], "snapshot_id": plan["snapshot_id"], "scope": plan["snapshot"]["scope"]}
    if workspace.is_dir() and marker_path.is_file():
        try:
            existing = json.loads(marker_path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            existing = None
        if existing == marker:
            try:
                verify_workspace(repo, plan, workspace)
                return workspace
            except (ValueError, OSError):
                pass
    if workspace.exists() or workspace.is_symlink():
        resolved = workspace.resolve()
        require(resolved.parent == run_dir, "refusing to replace a workspace outside the run directory")
        if workspace.is_dir() and not workspace.is_symlink():
            shutil.rmtree(workspace)
        else:
            workspace.unlink()
    if marker_path.is_file():
        marker_path.unlink()
    _build(repo, plan, workspace)
    try:
        verify_workspace(repo, plan, workspace)
    except (ValueError, OSError):
        shutil.rmtree(workspace, ignore_errors=True)
        raise
    marker_path.write_text(json.dumps(marker, indent=2) + "\n", encoding="utf-8", newline="\n")
    return workspace
