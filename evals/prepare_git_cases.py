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


def git(repo, *args):
    timestamp = "2026-01-01T00:00:00Z"
    return subprocess.check_output(
        ["git", "-C", repo, "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false",
         "-c", "user.name=Review Fixture", "-c", "user.email=fixture@example.invalid",
         "-c", f"core.hooksPath={repo.parent / 'empty-hooks'}", *args],
        env={**os.environ, "GIT_AUTHOR_DATE": timestamp, "GIT_COMMITTER_DATE": timestamp},
    )


def prepare(destination):
    destination.mkdir(parents=True, exist_ok=False)
    cases = json.loads((ROOT / "fixtures/git-cases.json").read_text(encoding="utf-8"))
    manifest = {}
    for case in cases:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", case["id"]) or case["id"] in manifest:
            raise ValueError("fixture ID must be unique and path-safe")
        folder = destination / case["id"]
        repo = folder / "workshop"
        repo.mkdir(parents=True)
        git(repo, "init", "--quiet", "--initial-branch=main", "--object-format=sha1")
        for item in case["files"]:
            relative = item["path"]
            path = repo / relative
            if (not path.is_relative_to(repo) or any(c in relative for c in "\\:\0")
                    or any(part.lower() in ("", ".", "..", ".git") for part in relative.split("/")) or path.exists()):
                raise ValueError("fixture path must be relative to its repository")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(item["before"].encode())
        git(repo, "add", "--", ".")
        git(repo, "commit", "--quiet", "-m", "Fixture baseline")
        for item in case["files"]:
            if "after" in item:
                (repo / item["path"]).write_bytes(item["after"].encode())
        patch = git(repo, "diff", "--binary", "--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", "HEAD", "--")
        (folder / "change.diff").write_bytes(patch)
        manifest[case["id"]] = {"base": git(repo, "rev-parse", "HEAD").decode().strip(),
                                "patch_sha256": hashlib.sha256(patch).hexdigest(),
                                "paths": git(repo, "diff", "--name-only", "HEAD", "--").decode().splitlines()}
    (destination / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    print(json.dumps(prepare(args.destination.resolve()), indent=2))
