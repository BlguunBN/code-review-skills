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
import stat
import subprocess
import sys
import tempfile

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))
import execution_policy


def _git_env():
    """Scrubbed Git environment: ambient overrides and signing keys never inherit."""
    return execution_policy.child_env(os.environ, execution_policy.default_scratch())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _git_argv(root, args):
    """Git argv with candidate-config execution points neutralized.

    Repository config travels with the checkout (including operator
    bundles), so fsmonitor/hooks/pager settings must never execute on the
    supervisor host while inspecting a candidate tree.
    """
    hooks = execution_policy.default_scratch() / "empty-hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    return ["git", "--no-replace-objects",
            "-c", "core.fsmonitor=", "-c", f"core.hooksPath={hooks}",
            "-c", "core.pager=cat", "-C", str(root), *args]


def git_bytes(root, *args, input_bytes=None):
    result = subprocess.run(_git_argv(root, args),
                            input=input_bytes, capture_output=True, check=False, env=_git_env())
    require(result.returncode == 0,
            f"Git {args[0]} failed in workspace: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def git_rc(root, *args):
    result = subprocess.run(_git_argv(root, args),
                            capture_output=True, check=False, env=_git_env())
    return result.returncode


def records(data):
    return data.rstrip(b"\0").split(b"\0") if data else []


def fingerprint(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(encoded).hexdigest()


def _reparse_or_link(path, info):
    attributes = getattr(info, "st_file_attributes", 0)
    reparse_point = bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
    return stat.S_ISLNK(info.st_mode) or reparse_point


def inventory(root):
    """Hash source paths, bytes, and modes without following filesystem links.

    The root Git metadata and generated root OpenQodex cache are deliberately
    omitted. Nested metadata and all other entries, including ignored files,
    remain part of the inventory.
    """
    root = Path(root)
    try:
        root_info = root.lstat()
    except OSError as error:
        raise ValueError(f"cannot inventory workspace root: {error}") from error
    require(stat.S_ISDIR(root_info.st_mode) and not _reparse_or_link(root, root_info),
            "workspace inventory root must be a real directory")
    root = root.resolve()
    result = {}

    # The root .git entry is excluded from source evidence, but it must still
    # be an ordinary Git directory or worktree pointer file. A link here could
    # redirect graph tooling outside the expendable copy.
    git_entry = root / ".git"
    try:
        git_info = git_entry.lstat()
    except FileNotFoundError:
        git_info = None
    except OSError as error:
        raise ValueError(f"cannot inspect root Git metadata: {error}") from error
    if git_info is not None:
        require(not _reparse_or_link(git_entry, git_info)
                and (stat.S_ISDIR(git_info.st_mode) or stat.S_ISREG(git_info.st_mode)),
                "unsupported root Git metadata entry")

    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as scan:
                entries = sorted(scan, key=lambda entry: entry.name)
        except OSError as error:
            relative = directory.relative_to(root).as_posix()
            raise ValueError(f"cannot read workspace directory {relative or '.'}: {error}") from error
        for entry in entries:
            relative_path = Path(entry.path).relative_to(root)
            relative = relative_path.as_posix()
            if relative == ".git" or relative == ".openqodex":
                continue
            path = Path(entry.path)
            try:
                before = entry.stat(follow_symlinks=False)
            except OSError as error:
                raise ValueError(f"cannot inspect workspace entry {relative}: {error}") from error
            require(not _reparse_or_link(path, before), f"symlink or junction in graph source: {relative}")
            mode = stat.S_IMODE(before.st_mode)
            if stat.S_ISDIR(before.st_mode):
                result[f"{relative}/"] = f"dir:{mode:o}"
                pending.append(path)
                continue
            require(stat.S_ISREG(before.st_mode), f"unsupported workspace entry: {relative}")
            try:
                digest = hashlib.sha256()
                with path.open("rb") as source:
                    for chunk in iter(lambda: source.read(256 * 1024), b""):
                        digest.update(chunk)
                after = path.lstat()
            except OSError as error:
                raise ValueError(f"cannot read workspace file {relative}: {error}") from error
            require(not _reparse_or_link(path, after) and stat.S_ISREG(after.st_mode),
                    f"workspace entry changed type while hashing: {relative}")
            # DirEntry.stat omits stable device/inode identities on Windows;
            # size, timestamp and mode are portable mutation indicators.
            stable_fields = ("st_size", "st_mtime_ns", "st_mode")
            require(all(getattr(before, field, None) == getattr(after, field, None) for field in stable_fields),
                    f"workspace entry changed while hashing: {relative}")
            result[relative] = f"file:{mode:o}:{digest.hexdigest()}"
    return result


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
                   check=True, capture_output=True, env=_git_env())
    if scope == "committed":
        git_bytes(workspace, "checkout", "--quiet", "--detach", state["head"])
        return
    git_bytes(workspace, "update-ref", "--no-deref", "HEAD", state["head"])
    index_data = git_bytes(repo, "ls-files", "--stage", "-z")
    # A local clone transfers objects reachable from refs, but staged index
    # blobs are commonly dangling from the clone's point of view. Materialize
    # each such blob before installing the index that references it.
    for relative, mode, sha in _index_entries(index_data):
        if mode == "160000" or git_rc(workspace, "cat-file", "-e", f"{sha}^{{blob}}") == 0:
            continue
        blob = git_bytes(repo, "cat-file", "blob", sha)
        result = subprocess.run(["git", "--no-replace-objects", "-C", str(workspace),
                                 "hash-object", "-w", "--stdin"],
                                input=blob, capture_output=True, check=False, env=_git_env())
        require(result.returncode == 0,
                f"Git hash-object failed for staged blob {relative}: "
                f"{result.stderr.decode(errors='replace').strip()}")
        transferred = result.stdout.decode("ascii", errors="replace").strip()
        require(transferred == sha, f"transferred staged blob identity mismatch: {relative}")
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


def verify_bundle(bundle, expected_sha256):
    """Verify an operator bundle against its pin before any use.

    The bundle must be a real directory holding a self-contained git
    checkout (``.git`` present, so plan/workspace verification can replay
    against it) whose tree digest matches the operator pin.
    """
    from store import tree_sha256

    bundle = Path(bundle).resolve()
    require(bundle.is_dir() and not _reparse_or_link(bundle, bundle.lstat()),
            "restricted bundle must be a real directory")
    git_marker = bundle / ".git"
    require(git_marker.exists() and not git_marker.is_symlink(),
            "restricted bundle must be a self-contained git checkout")
    if git_marker.is_file():
        first_line = git_marker.read_text(encoding="utf-8", errors="replace").splitlines()[:1]
        require(bool(first_line) and first_line[0].startswith("gitdir:"),
                "restricted bundle .git file must name an in-bundle gitdir")
        target = Path(first_line[0].split(":", 1)[1].strip())
        if not target.is_absolute():
            target = (bundle / target).resolve()
        require(target.resolve().is_relative_to(bundle),
                "restricted bundle gitdir must resolve inside the bundle")
    require(tree_sha256(bundle) == str(expected_sha256).lower(),
            "restricted bundle digest does not match the operator pin")
    return bundle


def materialize_bundle(bundle, run_dir, expected_sha256):
    """Copy an operator-exported immutable bundle as the run workspace.

    The restricted lane never clones the candidate repo: the operator
    exports a self-contained bundle and pins its tree digest
    (``store.tree_sha256`` over the bundle). A digest mismatch refuses
    before any plan or tool input uses the copy.
    """
    from store import tree_sha256

    bundle = verify_bundle(bundle, expected_sha256)
    run_dir = Path(run_dir).resolve()
    run_dir.mkdir(parents=True, exist_ok=True)
    workspace = run_dir / "workspace"
    marker_path = run_dir / "workspace.json"
    if workspace.exists() or workspace.is_symlink():
        resolved = workspace.resolve()
        require(resolved.parent == run_dir, "refusing to replace a workspace outside the run directory")
        if workspace.is_dir() and not workspace.is_symlink():
            shutil.rmtree(workspace)
        else:
            workspace.unlink()
    shutil.copytree(bundle, workspace, symlinks=False)
    if tree_sha256(workspace) != str(expected_sha256).lower():
        shutil.rmtree(workspace, ignore_errors=True)
        raise ValueError("restricted bundle copy digest mismatch")
    marker = {"bundle_sha256": str(expected_sha256).lower()}
    marker_path.write_text(json.dumps(marker, indent=2) + "\n", encoding="utf-8", newline="\n")
    return workspace
