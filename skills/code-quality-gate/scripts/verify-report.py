#!/usr/bin/env python3
"""Plan and verify a local review. Requires Python 3.11 and Git."""

import argparse
from fnmatch import fnmatchcase
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys


RISKS = ("low", "standard", "high")
STATUSES = ("PASS", "FAIL", "INCOMPLETE", "NOT_REQUIRED")
SURFACES = {
    "authorization": ("auth/**", "**/auth/**", "auth.*", "**/auth.*", "*permission*", "*rbac*"),
    "tenant": ("**/*tenant*", "**/*workspace-policy*"),
    "database": ("*.sql", "migrations/**", "**/migrations/**", "**/*schema.prisma"),
    "api": ("api/**", "**/api/**", "**/functions/**", "**/routes/**"),
    "frontend": ("*.tsx", "*.jsx"),
    "private-data": ("**/*private-data*", "**/*student-record*"),
    "secrets": (".env*", "**/.env*", "*.pem", "*.key", "**/*credential*"),
    "supply-chain": ("*lock.json", "*lock.yaml", "*lock.toml", "*yarn.lock", "*Cargo.lock", "*requirements*.txt", "*go.sum", "*package.json", "*pyproject.toml", "*go.mod"),
    "ci": (".github/workflows/**", ".github/actions/**", ".gitlab-ci.yml"),
}
HIGH_SURFACES = {"authorization", "tenant", "database", "private-data", "secrets", "ci"}
ROUTES = {
    "authorization": ("authorization-tests",), "tenant": ("authorization-tests",),
    "database": ("database-policy-tests",), "api": ("static-source-analysis", "api-contract-tests"),
    "frontend": ("static-source-analysis",), "private-data": ("static-source-analysis", "data-handling-tests"),
    "secrets": ("secret-scan",), "supply-chain": ("dependency-scan",), "ci": ("workflow-analysis",),
}
SCOPE = ("committed", "staged", "working")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def fingerprint(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def git(root, *args):
    result = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *args], capture_output=True, check=False)
    require(result.returncode == 0, f"Git {args[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def object_id(root, ref):
    return git(root, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()


def records(data):
    return data.rstrip(b"\0").split(b"\0") if data else []


def snapshot(args):
    root = Path(os.fsdecode(git(args.repo, "rev-parse", "--show-toplevel").rstrip(b"\r\n"))).resolve()
    require(args.scope == "committed" or args.candidate == "HEAD", "--candidate applies to committed reviews")
    require(args.scope != "committed" or args.base, "committed scope requires --base")
    head = object_id(root, args.candidate)
    target = object_id(root, args.base or "HEAD")
    bases = git(root, "merge-base", "--all", target, head).decode().splitlines()
    require(len(bases) == 1, "comparison needs one merge base")
    base = bases[0]
    state = {"scope": args.scope, "target": target, "base": base, "head": head, "index": None, "working": None}
    diff = ("diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--ignore-submodules=none", "--name-only", "-z")
    if args.scope == "committed":
        paths = records(git(root, *diff, base, head, "--"))
        return state, sorted(map(os.fsdecode, paths))

    index = git(root, "ls-files", "--stage", "-z")
    entries = [line.split(b"\t", 1) for line in records(index)]
    require(all(meta.split()[-1] == b"0" for meta, _ in entries), "unmerged index cannot be reviewed")
    state["index"] = hashlib.sha256(index).hexdigest()
    paths = set(records(git(root, *diff, "--cached", base, "--")))
    if args.scope == "working":
        require(all(not meta.startswith(b"160000 ") for meta, _ in entries), "working scope with submodules is unsupported")
        tags = records(git(root, "ls-files", "-v", "-z"))
        require(all(entry[:1] != b"S" and not entry[:1].islower() for entry in tags),
                "working scope requires visible tracked paths without skip-worktree or assume-unchanged flags")
        paths.update(records(git(root, *diff, "--")))
        new_paths = set(records(git(root, "ls-files", "--others", "--exclude-standard", "-z")))
        paths.update(new_paths)
        content = []
        for name in sorted(new_paths | {name for _, name in entries}):
            relative = os.fsdecode(name)
            path = root / relative
            require(path.parent.resolve().is_relative_to(root), f"working path leaves the repository: {relative}")
            if path.is_symlink():
                content.append((relative, "symlink", os.readlink(path)))
            elif path.is_file():
                with path.open("rb") as file:
                    content.append((relative, path.stat().st_mode & 0o111, hashlib.file_digest(file, "sha256").hexdigest()))
            else:
                require(not path.exists(), f"unsupported working path: {relative}")
                content.append((relative, "absent"))
        state["working"] = fingerprint(content)
    require(git(root, "ls-files", "--stage", "-z") == index, "index changed during capture")
    require(object_id(root, "HEAD") == head, "HEAD changed during capture")
    return state, sorted(map(os.fsdecode, paths))


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"), object_pairs_hook=unique_pairs)


def keys(value, required, label, optional=()):
    require(isinstance(value, dict) and set(required) <= value.keys() <= set(required) | set(optional), f"invalid fields: {label}")


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def strings(values, label):
    require(isinstance(values, list) and all(map(nonempty, values)), f"expected a list of strings: {label}")
    require(len(set(values)) == len(values), f"duplicate values: {label}")
    return values


def load_policy(path):
    if path is None:
        return {"version": 1}
    policy = read_json(path)
    keys(policy, ("version",), "profile", ("required_checks", "surface_checks", "high_risk_paths", "surfaces", "require_registry"))
    require(type(policy["version"]) is int and policy["version"] == 1, "unsupported profile version")
    for name in ("required_checks", "high_risk_paths"):
        strings(policy.get(name, []), name)
    require(type(policy.get("require_registry", False)) is bool, "require_registry must be boolean")
    for name in ("surface_checks", "surfaces"):
        mapping = policy.get(name, {})
        require(isinstance(mapping, dict), f"expected a mapping: {name}")
        for surface, values in mapping.items():
            require(surface in SURFACES, f"unknown surface: {surface}")
            strings(values, f"{name}.{surface}")
    return policy


def matches(path, pattern):
    return fnmatchcase(path, pattern) or (pattern.startswith("**/") and fnmatchcase(path, pattern[3:]))


def make_plan(args):
    state, paths = snapshot(args)
    policy = load_policy(args.profile)
    surfaces = set(args.surface)
    for name, patterns in SURFACES.items():
        rules = (*patterns, *policy.get("surfaces", {}).get(name, []))
        if any(matches(path.lower(), pattern.lower()) for path in paths for pattern in rules):
            surfaces.add(name)
    high_path = any(matches(path, rule) for path in paths for rule in policy.get("high_risk_paths", []))
    risk = "high" if high_path or surfaces & HIGH_SURFACES else args.min_risk
    default_risk = "low" if paths and all(PurePosixPath(p).suffix in {".md", ".txt", ".po"} for p in paths) else "standard"
    risk = max(risk, default_risk, args.min_risk, key=RISKS.index)
    checks = set(policy.get("required_checks", []))
    for surface in surfaces:
        checks.update(policy.get("surface_checks", {}).get(surface, []))
    mode = {"low": "FAST", "standard": "STANDARD", "high": "DEEP"}[risk]
    if args.architecture:
        mode = "ARCHITECTURE"
    plan = {
        "snapshot": state, "snapshot_id": fingerprint(state), "policy_id": fingerprint(policy),
        "risk": risk, "mode": mode, "surfaces": sorted(surfaces), "paths": paths,
        "suggested_checks": sorted({check for surface in surfaces for check in ROUTES[surface]}),
        "required_checks": sorted(checks), "require_independent": risk == "high",
        "require_registry": policy.get("require_registry", False),
    }
    return {**plan, "plan_id": fingerprint(plan)}


def relative_path(value):
    return (nonempty(value) and value == str(PurePosixPath(value)) and not value.startswith("/")
            and not any(c in value for c in "\\:\0") and not {"..", ".", ".git"}.intersection(value.split("/")))


def finding_id(item):
    return fingerprint([item[k] for k in ("rule", "path", "symbol")])


def validate_finding(item):
    text_fields = ("rule", "symbol", "title", "impact", "evidence", "remediation")
    keys(item, (*text_fields, "fingerprint", "path", "line", "severity", "state", "blocking"), "finding", ("cwe",))
    require(all(nonempty(item[field]) for field in text_fields) and relative_path(item["path"]), "invalid finding text or path")
    require(type(item["line"]) is int and item["line"] > 0, "invalid finding line")
    require(item["severity"] in ("critical", "high", "medium", "low", "info"), "invalid severity")
    require(item["state"] in ("confirmed", "refuted", "unverified", "resolved"), "invalid finding state")
    require(type(item["blocking"]) is bool and item["fingerprint"] == finding_id(item), "invalid finding fingerprint or blocking flag")
    if "cwe" in item:
        require(isinstance(item["cwe"], str) and re.fullmatch(r"CWE-[1-9][0-9]*", item["cwe"]), "invalid CWE identifier")


def blocking(issue):
    return issue["blocking"] or issue["severity"] in ("critical", "high")


def open_blocker(issue):
    return issue is not None and issue["state"] in ("confirmed", "unverified") and blocking(issue)


def by_key(items, key, validator):
    require(isinstance(items, list), f"invalid list: {key}")
    result = {}
    for item in items:
        validator(item)
        require(item[key] not in result, f"duplicate {key}: {item[key]}")
        result[item[key]] = item
    return result


def validate_evidence(item, name, snapshot_id):
    optional = ("role",) if name == "reviewer" else ()
    keys(item, (name, "snapshot_id", "status", "evidence", *optional), name)
    require(nonempty(item[name]) and nonempty(item["evidence"]), f"missing {name} evidence")
    require(item["snapshot_id"] == snapshot_id, f"stale evidence: {name} {item[name]}")
    require(item["status"] in STATUSES, f"invalid status: {item[name]}")
    if optional:
        require(item["role"] in ("primary", "independent"), "invalid reviewer role")


def validate_coverage(item):
    keys(item, ("path", "status", "evidence"), "coverage")
    require(relative_path(item["path"]) and nonempty(item["evidence"]), "invalid coverage path or evidence")
    require(item["status"] in ("reviewed", "omitted"), "invalid coverage status")


def inspect_report(report, plan):
    keys(report, ("version", "plan_id", "snapshot_id", "verdict", "checks", "reviews", "coverage", "findings"), "report")
    require(type(report["version"]) is int and report["version"] == 1, "unsupported report version")
    require(report["snapshot_id"] == plan["snapshot_id"], "snapshot changed")
    require(report["plan_id"] == plan["plan_id"], "review policy or routing changed")
    require(report["verdict"] in STATUSES[:3], "invalid verdict")
    sid = plan["snapshot_id"]
    checks = by_key(report["checks"], "id", lambda item: validate_evidence(item, "id", sid))
    reviews = by_key(report["reviews"], "reviewer", lambda item: validate_evidence(item, "reviewer", sid))
    require(len({name.strip().casefold() for name in reviews}) == len(reviews), "reviewer identities must be distinct")
    coverage = by_key(report["coverage"], "path", validate_coverage)
    findings = by_key(report["findings"], "fingerprint", validate_finding)
    require(set(coverage) <= set(plan["paths"]), "coverage includes paths outside the comparison")
    return checks, reviews, coverage, findings


def read_registry(path):
    if path is None:
        return {}
    registry = read_json(path)
    keys(registry, ("version", "findings"), "registry")
    require(type(registry["version"]) is int and registry["version"] == 1, "unsupported registry version")
    return by_key(registry["findings"], "fingerprint", validate_finding)


def readiness(plan, report, registry):
    checks, reviews, coverage, findings = inspect_report(report, plan)
    blockers, gaps = [], []
    if not plan["paths"]:
        gaps.append("the comparison has no changed paths")
    for check_id in plan["required_checks"]:
        status = checks.get(check_id, {}).get("status")
        if status == "FAIL":
            blockers.append(f"required check failed: {check_id}")
        elif status != "PASS":
            gaps.append(f"required check missing a pass: {check_id}")
    roles = {review["role"] for review in reviews.values() if review["status"] == "PASS"}
    blockers.extend(f"review failed: {review['reviewer']}" for review in reviews.values() if review["status"] == "FAIL")
    for role in ("primary", "independent") if plan["require_independent"] else ("primary",):
        if role not in roles:
            gaps.append(f"missing completed {role} review")
    gaps.extend(f"unreviewed path: {path}" for path in plan["paths"] if coverage.get(path, {}).get("status") != "reviewed")
    for identifier, issue in findings.items():
        if not (blocking(issue) or open_blocker(registry.get(identifier))):
            continue
        if issue["state"] == "confirmed":
            blockers.append(f"blocking finding: {issue['title']}")
        elif issue["state"] == "unverified":
            gaps.append(f"unverified blocking finding: {issue['title']}")
    for identifier, issue in registry.items():
        if issue["state"] in ("confirmed", "unverified") and identifier not in findings:
            gaps.append(f"open registry finding omitted: {issue['title']}")
    verdict = "FAIL" if blockers else "INCOMPLETE" if gaps else "PASS"
    require(report["verdict"] == verdict, f"reported verdict {report['verdict']} disagrees with {verdict}: {'; '.join(blockers + gaps)}")
    return {"verdict": verdict, "snapshot_id": plan["snapshot_id"], "blockers": blockers, "gaps": gaps}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "verify", "registry"):
        command = commands.add_parser(name)
        command.add_argument("--repo", default=".")
        command.add_argument("--scope", choices=SCOPE, default="working")
        command.add_argument("--base")
        command.add_argument("--candidate", default="HEAD")
        command.add_argument("--profile")
        command.add_argument("--min-risk", choices=RISKS, default="low")
        command.add_argument("--surface", choices=SURFACES, action="append", default=[])
        command.add_argument("--architecture", action="store_true")
        if name != "plan":
            command.add_argument("report")
            command.add_argument("--registry")
    mark = commands.add_parser("fingerprint")
    for field in ("rule", "path", "symbol"):
        mark.add_argument(field)
    args = parser.parse_args()
    try:
        if args.command == "fingerprint":
            require(relative_path(args.path), "invalid path for fingerprint")
            print(finding_id(vars(args)))
            return 0
        plan = make_plan(args)
        if args.command == "plan":
            result = plan
        else:
            require(not plan["require_registry"] or args.registry, "a trusted finding registry is required")
            report, registry = read_json(args.report), read_registry(args.registry)
            result = readiness(plan, report, registry)
            if args.command == "registry":
                for finding in report["findings"]:
                    identifier = finding["fingerprint"]
                    previous = registry.get(identifier)
                    if open_blocker(previous):
                        finding = {**finding, "blocking": True}
                    registry[identifier] = finding
                result = {"version": 1, "findings": [registry[k] for k in sorted(registry)]}
        print(json.dumps(result, indent=2))
        return 1 if args.command == "verify" and result["verdict"] != "PASS" else 0
    except (ValueError, OSError) as error:
        print(f"review gate: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
