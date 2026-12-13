#!/usr/bin/env python3
"""Materialize the read-only benchmark inputs in fresh local Git repositories."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parent
WINDOWS_DEVICES = re.compile(r"con|conin\$|conout\$|prn|aux|nul|com[0-9]|lpt[0-9]", re.IGNORECASE)


def git(repo, *args):
    timestamp = "2026-01-01T00:00:00Z"
    return subprocess.check_output(
        ["git", "-C", repo, "--literal-pathspecs", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false",
         "-c", f"core.attributesFile={os.devnull}",
         "-c", "user.name=Review Fixture", "-c", "user.email=fixture@example.invalid",
         "-c", f"core.hooksPath={repo.parent / 'empty-hooks'}", *args],
        env={
            **{key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")},
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_AUTHOR_DATE": timestamp,
            "GIT_COMMITTER_DATE": timestamp,
        },
    )


def _validate_files(items):
    if not isinstance(items, list) or not items:
        raise ValueError("fixture files must be a nonempty list")
    files = {}
    checkout = {}
    for item in items:
        relative = item.get("path") if isinstance(item, dict) else None
        if not isinstance(relative, str):
            raise ValueError("fixture path must be a string")
        parts = relative.split("/")
        for depth, part in enumerate(parts, start=1):
            stem = part.partition(".")[0].rstrip(" ")
            if (not re.fullmatch(r"[ -~]{1,255}", part) or part.endswith((".", " "))
                    or any(char in part for char in '\\:<>"|?*~')
                    or part.casefold() == ".git" or WINDOWS_DEVICES.fullmatch(stem)):
                raise ValueError(f"fixture path is not portable: {relative!r}")
            prefix = "/".join(parts[:depth])
            name = prefix.casefold()
            is_file = depth == len(parts)
            if name in checkout and (is_file or checkout[name] != (prefix, False)):
                raise ValueError(f"fixture path collides at {prefix!r}")
            checkout[name] = (prefix, is_file)

        if "before" not in item:
            raise ValueError(f"fixture file is missing before: {relative!r}")
        before = item["before"]
        after = item.get("after", before)
        if ((before is None and after is None)
                or any(value is not None and not isinstance(value, str) for value in (before, after))):
            raise ValueError(f"fixture file requires text before, after, or both: {relative!r}")
        files[relative] = (None if before is None else before.encode("utf-8"),
                           None if after is None else after.encode("utf-8"))
    return files


def prepare_cases(destination: Path, cases: list[dict]) -> dict:
    """Build neutral Git fixtures from prevalidated source snapshots.

    Each file has text or null in `before`. An omitted `after` keeps it,
    text adds or replaces it, and null deletes it. Case metadata is operator-only.
    The output must resolve outside the source checkout.
    """
    return _prepare_cases(destination, cases, allow_in_checkout=False)


def _prepare_cases(destination: Path, cases: list[dict], *, allow_in_checkout: bool) -> dict:
    if not isinstance(cases, list):
        raise ValueError("fixture cases must be a list")
    sources = {}
    for case in cases:
        case_id = case.get("id") if isinstance(case, dict) else None
        if (not isinstance(case_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,254}", case_id)
                or WINDOWS_DEVICES.fullmatch(case_id) or case_id in sources):
            raise ValueError("fixture ID must be unique and path-safe")
        sources[case_id] = _validate_files(case.get("files"))

    if destination.is_symlink():
        raise ValueError(f"fixture destination already exists: {destination}")
    destination = destination.resolve()
    if not allow_in_checkout and destination.is_relative_to(ROOT.parent):
        raise ValueError(f"fixture destination must be outside the source checkout: {destination}")
    try:
        destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    except FileExistsError as exc:
        raise ValueError(f"fixture destination already exists: {destination}") from exc
    manifest = {}
    for case_id, files in sources.items():
        folder = destination / case_id
        repo = folder / "workshop"
        repo.mkdir(parents=True)
        git(repo, "init", "--quiet", "--initial-branch=main", "--object-format=sha1", "--template=")
        for relative, (before, _) in files.items():
            if before is not None:
                path = repo / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(before)
        git(repo, "add", "--force", "--", ".")
        git(repo, "commit", "--quiet", "--allow-empty", "-m", "Fixture baseline")
        added = []
        for relative, (before, after) in files.items():
            if before == after:
                continue
            path = repo / relative
            if after is None:
                path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(after)
                if before is None:
                    added.append(relative)
        if added:
            git(repo, "add", "--intent-to-add", "--force", "--", *added)
        patch = git(repo, "diff", "--binary", "--no-color", "--no-ext-diff", "--no-textconv",
                    "--no-renames", "--src-prefix=a/", "--dst-prefix=b/", "HEAD", "--")
        (folder / "change.diff").write_bytes(patch)
        paths = git(repo, "diff", "--no-renames", "--name-only", "-z", "HEAD", "--").decode().split("\0")
        manifest[case_id] = {
            "base": git(repo, "rev-parse", "HEAD").decode().strip(),
            "patch_sha256": hashlib.sha256(patch).hexdigest(),
            "paths": paths[:-1],
        }
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def prepare(destination):
    cases = json.loads((ROOT / "fixtures/git-cases.json").read_text(encoding="utf-8"))
    return _prepare_cases(destination, cases, allow_in_checkout=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    print(json.dumps(prepare(args.destination.resolve()), indent=2))
