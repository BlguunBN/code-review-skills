#!/usr/bin/env python3
"""Plan and verify a local review. Requires Python 3.11 and Git."""

import argparse
import ast
from fnmatch import fnmatchcase
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))
import execution_policy
import routing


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
    "database": ("database-lint", "database-policy-tests"), "api": ("static-source-analysis", "api-contract-tests"),
    "frontend": ("static-source-analysis",), "private-data": ("static-source-analysis", "data-handling-tests"),
    "secrets": ("secret-scan",), "supply-chain": ("dependency-scan",), "ci": ("workflow-analysis",),
}
SCOPE = ("committed", "staged", "working")
SHA256 = re.compile(r"[0-9a-f]{64}")
MANIFEST_NAMES = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "requirements.txt", "pipfile.lock", "poetry.lock", "gemfile.lock", "composer.lock",
    "go.mod", "go.sum", "cargo.toml", "cargo.lock", "pyproject.toml",
}
SENSITIVE_PARTS = {
    "auth", "authn", "authz", "authenticate", "authorization", "authorize",
    "session", "cookie", "password", "passwd", "secret", "token", "credential",
    "crypto", "encrypt", "decrypt", "eval", "exec", "compile", "permission", "rbac",
}
SENSITIVE_IMPORTS = {"subprocess", "ctypes", "socket", "importlib"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def fingerprint(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def git(root, *args):
    # Scrubbed execution-policy environment: ambient Git overrides and
    # signing keys never reach Git. FAKE_GIT_* passes only so the test
    # doubles keep working; everything else follows AUTHORITY rules.
    env = execution_policy.child_env(
        os.environ, execution_policy.default_scratch(), passthrough=("FAKE_GIT_",))
    result = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *args],
                            capture_output=True, check=False, env=env)
    require(result.returncode == 0, f"Git {args[0]} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def object_id(root, ref):
    return git(root, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()


def records(data):
    return data.rstrip(b"\0").split(b"\0") if data else []


SOURCE_LIMIT = 512 * 1024


def inspect_blobs(root, entries, paths, reasons):
    for meta, name in entries:
        if name not in paths or not name.lower().endswith(b".py"):
            continue
        mode, oid = meta[:2]
        if mode.startswith(b"100"):
            path = os.fsdecode(name)
            if int(git(root, "cat-file", "-s", oid.decode())) > SOURCE_LIMIT:
                reasons.append(f"oversized-source:{path}")
            else:
                reasons.extend(python_signals(path, git(root, "cat-file", "blob", oid.decode())))


def snapshot(args, reasons=None):
    reasons = [] if reasons is None else reasons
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
        # Raw diff pairs contain the destination mode and full blob ID.
        raw = records(git(root, *diff[:-2], "--raw", "--no-abbrev", "-z", base, head, "--"))
        paths = raw[1::2]
        entries = []
        for header, name in zip(raw[::2], paths, strict=True):
            _, mode, _, oid, _ = header.split()
            entries.append(((mode, oid), name))
        inspect_blobs(root, entries, set(paths), reasons)
        return state, sorted(map(os.fsdecode, paths))

    index = git(root, "ls-files", "--stage", "-z")
    entries = [line.split(b"\t", 1) for line in records(index)]
    require(all(meta.split()[-1] == b"0" for meta, _ in entries), "unmerged index cannot be reviewed")
    state["index"] = hashlib.sha256(index).hexdigest()
    paths = set(records(git(root, *diff, "--cached", base, "--")))
    if args.scope == "staged":
        inspect_blobs(root, ((meta.split(), name) for meta, name in entries), paths, reasons)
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
                    digest = hashlib.sha256()
                    if name in paths and name.lower().endswith(b".py"):
                        source = file.read(SOURCE_LIMIT + 1)
                        digest.update(source)
                        reasons.extend(python_signals(relative, source))
                    for chunk in iter(lambda: file.read(256 * 1024), b""):
                        digest.update(chunk)
                    content.append((relative, path.stat().st_mode & 0o111, digest.hexdigest()))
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


def read_document(path, trusted_sha=None):
    raw = Path(path).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if trusted_sha is not None:
        require(SHA256.fullmatch(trusted_sha) and digest == trusted_sha, f"trusted SHA-256 mismatch: {path}")
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_pairs), digest


def keys(value, required, label, optional=()):
    require(isinstance(value, dict) and set(required) <= value.keys() <= set(required) | set(optional), f"invalid fields: {label}")


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def strings(values, label):
    require(isinstance(values, list) and all(map(nonempty, values)), f"expected a list of strings: {label}")
    require(len(set(values)) == len(values), f"duplicate values: {label}")
    return values


def load_policy(path, trusted_sha):
    if path is None:
        return {"version": 1}
    policy, _ = read_document(path, trusted_sha)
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


def python_signals(path, source):
    if len(source) > SOURCE_LIMIT:
        return [f"oversized-source:{path}"]
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return [f"unparsed-source:{path}"]
    reasons = []
    seen = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots = [alias.name.split(".")[0] for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots = [node.module.split(".")[0]]
        else:
            roots = []
        for root in roots:
            if root in SENSITIVE_IMPORTS and root not in seen:
                seen.add(root)
                reasons.append(f"sensitive-import:{path}:{root}")
        names = []
        if isinstance(node, ast.Name):
            names.append(node.id)
        elif isinstance(node, ast.Attribute):
            names.append(node.attr)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(node.name)
        for name in names:
            parts = {part for part in re.split(r"[^a-z0-9]+", name.lower()) if part} | {name.lower()}
            if parts & SENSITIVE_PARTS and name not in seen:
                seen.add(name)
                reasons.append(f"sensitive-symbol:{path}:{name}")
    return reasons


def content_signals(repo, paths, head, reasons):
    for path in paths:
        if PurePosixPath(path).name.lower() in MANIFEST_NAMES:
            reasons.append(f"manifest-change:{path}")
    if paths:
        # Bound argv on Windows as well as POSIX. Escalate instead of silently
        # losing churn analysis when the changed path list is too large.
        if sum(len(path.encode("utf-8", "surrogateescape")) + 3 for path in paths) > 24000:
            return sorted(set(reasons + ["large-change:history-limit"]))
        log = git(repo, "--literal-pathspecs", "log", "--name-only", "-z", "--format=", "-30", head, "--", *paths)
        touched = {path: 0 for path in paths}
        for name in records(log):
            path = os.fsdecode(name)
            if path in touched:
                touched[path] += 1
        reasons.extend(f"high-churn:{path}" for path, count in touched.items() if count >= 5)
    return sorted(set(reasons))


def make_plan(args):
    require(not args.strict or (args.profile and args.policy_sha256), "strict mode requires --profile and --policy-sha256")
    require(not args.policy_sha256 or args.profile, "--policy-sha256 requires --profile")
    policy = load_policy(args.profile, args.policy_sha256)
    reasons = []
    state, paths = snapshot(args, reasons)
    routed = {}
    for name, patterns in SURFACES.items():
        rules = (*patterns, *policy.get("surfaces", {}).get(name, []))
        routed[name] = [path for path in paths if any(matches(path.lower(), rule.lower()) for rule in rules)]
    surfaces = set(args.surface) | {name for name, matched in routed.items() if matched}
    high_paths = [path for path in paths if any(matches(path, rule) for rule in policy.get("high_risk_paths", []))]
    boundaries = {name: paths if name in args.surface else routed[name] for name in surfaces & HIGH_SURFACES}
    if high_paths or args.min_risk == "high":
        boundaries["change-wide"] = paths if args.min_risk == "high" else high_paths
    reasons = content_signals(args.repo, paths, state["head"], reasons)
    if reasons:
        boundaries["change-wide"] = paths
    risk = "high" if boundaries else args.min_risk
    default_risk = "low" if paths and all(PurePosixPath(p).suffix in {".md", ".txt", ".po"} for p in paths) else "standard"
    risk = max(risk, default_risk, args.min_risk, key=RISKS.index)
    checks = set(policy.get("required_checks", []))
    for surface in surfaces:
        checks.update(policy.get("surface_checks", {}).get(surface, []))
    if checks & routing.RESERVED_CHECKS:
        checks.update({"v5-context", "v5-challenge"})
        if set(surfaces) & {"authorization", "tenant", "database"}:
            checks.add("v5-invariant")
        if "database" in surfaces:
            checks.add("database-policy-tests")
    mode = {"low": "FAST", "standard": "STANDARD", "high": "DEEP"}[risk]
    if args.architecture:
        mode = "ARCHITECTURE"
    plan = {
        "snapshot": state, "snapshot_id": fingerprint(state), "policy_id": fingerprint(policy),
        "strict": args.strict, "trusted_policy_sha256": args.policy_sha256,
        "risk": risk, "mode": mode, "surfaces": sorted(surfaces), "paths": paths,
        "suggested_checks": sorted({check for surface in surfaces for check in ROUTES[surface]}),
        "required_checks": sorted(checks), "require_independent": risk == "high", "independent_boundaries": boundaries,
        "risk_reasons": reasons,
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
    keys(item, (*text_fields, "fingerprint", "path", "line", "severity", "state", "blocking"), "finding", ("cwe", "category", "occurrences"))
    require(all(nonempty(item[field]) for field in text_fields) and relative_path(item["path"]), "invalid finding text or path")
    require(type(item["line"]) is int and item["line"] > 0, "invalid finding line")
    require(item["severity"] in ("critical", "high", "medium", "low", "info"), "invalid severity")
    require(item["state"] in ("confirmed", "refuted", "unverified", "resolved"), "invalid finding state")
    require(type(item["blocking"]) is bool and item["fingerprint"] == finding_id(item), "invalid finding fingerprint or blocking flag")
    if "cwe" in item:
        require(isinstance(item["cwe"], str) and re.fullmatch(r"CWE-[1-9][0-9]*", item["cwe"]), "invalid CWE identifier")
    if "category" in item:
        require(item["category"] in ("security", "quality"), "invalid finding category")
    if "occurrences" in item:
        occurrences = item["occurrences"]
        require(isinstance(occurrences, list), "invalid finding occurrences")
        seen = set()
        for occurrence in occurrences:
            keys(occurrence, ("line", "source"), "finding occurrence", ("native_id", "id", "state"))
            require(type(occurrence["line"]) is int and occurrence["line"] > 0, "invalid finding occurrence line")
            require(nonempty(occurrence["source"]), "invalid finding occurrence source")
            if "native_id" in occurrence:
                require(nonempty(occurrence["native_id"]), "invalid finding occurrence native_id")
            if "id" in occurrence:
                require(is_digest(occurrence["id"]), "invalid finding occurrence id")
            if "state" in occurrence:
                require(occurrence["state"] in ("confirmed", "refuted", "unverified", "resolved"), "invalid finding occurrence state")
            marker = (occurrence["line"], occurrence["source"], occurrence.get("native_id") or "")
            require(marker not in seen, "duplicate finding occurrence")
            seen.add(marker)


def blocking(issue):
    security = issue.get("category") == "security" or "cwe" in issue
    return issue["blocking"] or issue["severity"] in ("critical", "high") or (security and issue["severity"] == "medium")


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


def validate_execution(item, name, strict):
    execution = item.get("execution")
    status = item["status"]
    finding_refs = item["finding_refs"]
    if "execution" not in item:
        require(not strict or status in ("INCOMPLETE", "NOT_REQUIRED"), f"missing execution record: {item[name]}")
        require(not finding_refs, "finding references require an execution record")
        return
    keys(execution, ("reference", "tool", "tool_version", "outcome", "exit_code", "artifacts"), "execution")
    require(all(nonempty(execution[key]) for key in ("reference", "tool", "tool_version")), "invalid execution identity")
    outcomes = {"PASS": ("passed", "findings"), "FAIL": ("failed", "findings"),
                "INCOMPLETE": ("error",), "NOT_REQUIRED": ()}
    require(execution["outcome"] in outcomes[status], "execution outcome disagrees with status")
    require((execution["outcome"] == "findings") == bool(finding_refs), "findings outcome requires finding references")
    exit_code = execution["exit_code"]
    require(exit_code is None or (type(exit_code) is int and (execution["outcome"] != "passed" or exit_code == 0)), "invalid execution exit code")

    def validate_artifact(artifact):
        keys(artifact, ("reference", "sha256"), "artifact")
        require(nonempty(artifact["reference"]) and is_digest(artifact["sha256"]), "invalid artifact reference or SHA-256")

    artifacts = by_key(execution["artifacts"], "reference", validate_artifact)
    require(not strict or artifacts, f"missing artifact hash: {item[name]}")


def is_digest(value):
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def validate_evidence(item, name, plan):
    review_fields = ("role", "coverage") if name == "reviewer" else ()
    keys(item, (name, "snapshot_id", "status", "evidence", "finding_refs", *review_fields), name, ("execution",))
    require(nonempty(item[name]) and nonempty(item["evidence"]), f"missing {name} evidence")
    require(item["snapshot_id"] == plan["snapshot_id"], f"stale evidence: {name} {item[name]}")
    require(item["status"] in STATUSES, f"invalid status: {item[name]}")
    require(all(map(is_digest, strings(item["finding_refs"], "finding_refs"))), "invalid finding reference")
    validate_execution(item, name, plan["strict"])
    if review_fields:
        require(item["role"] in ("primary", "independent"), "invalid reviewer role")
        coverage = by_key(item["coverage"], "path", validate_coverage)
        require(set(coverage) <= set(plan["paths"]), "reviewer coverage includes paths outside the comparison")
        if any(entry["status"] == "reviewed" for entry in coverage.values()):
            execution = item.get("execution") or {}
            require(bool(execution.get("artifacts")),
                    f"reviewed coverage requires artifact-bound execution: {item[name]}")
        for path, entry in coverage.items():
            require(all(path in plan["independent_boundaries"].get(boundary, []) for boundary in entry["boundaries"]),
                    f"coverage boundary does not apply to path: {path}")


def validate_coverage(item):
    keys(item, ("path", "status", "evidence", "boundaries"), "coverage", ("omitted_boundaries", "incomplete_boundaries"))
    require(relative_path(item["path"]), "invalid coverage path")
    require(item["status"] in ("reviewed", "omitted", "incomplete"), "invalid coverage status")
    require(isinstance(item["evidence"], str), "invalid coverage evidence")
    if item["status"] == "reviewed":
        require(nonempty(item["evidence"]), "reviewed coverage requires evidence")
    strings(item["boundaries"], "coverage boundaries")
    omitted = strings(item.get("omitted_boundaries", []), "coverage omitted boundaries")
    incomplete = strings(item.get("incomplete_boundaries", []), "coverage incomplete boundaries")
    require(not (set(item["boundaries"]) & set(omitted) | set(item["boundaries"]) & set(incomplete)
                 | set(omitted) & set(incomplete)), "coverage boundary states overlap")


def effective_states(issue):
    occurrences = issue.get("occurrences") or []
    if any("state" in occurrence for occurrence in occurrences):
        return [occurrence.get("state") or issue["state"] for occurrence in occurrences]
    return [issue["state"]]


def inspect_report(report, plan):
    keys(report, ("version", "plan_id", "snapshot_id", "verdict", "checks", "reviews", "findings"), "report")
    require(type(report["version"]) is int and report["version"] == 2, "unsupported report version (expected 2)")
    require(report["snapshot_id"] == plan["snapshot_id"], "snapshot changed")
    require(report["plan_id"] == plan["plan_id"], "review policy or routing changed")
    require(report["verdict"] in STATUSES[:3], "invalid verdict")
    checks = by_key(report["checks"], "id", lambda item: validate_evidence(item, "id", plan))
    reviews = by_key(report["reviews"], "reviewer", lambda item: validate_evidence(item, "reviewer", plan))
    require(len({name.strip().casefold() for name in reviews}) == len(reviews), "reviewer identities must be distinct")
    findings = by_key(report["findings"], "fingerprint", validate_finding)
    require(all("category" in finding for finding in findings.values()), "report findings require a category")
    for item in (*checks.values(), *reviews.values()):
        require(set(item["finding_refs"]) <= findings.keys(), "execution references a missing finding")
    executions = [item["execution"]["reference"] for item in (*checks.values(), *reviews.values()) if "execution" in item]
    require(len(executions) == len(set(executions)), "execution references must be distinct")
    return checks, reviews, findings


def authenticate_runs(args, plan, report, report_sha256, registry_sha256):
    if not plan["strict"]:
        return {"mode": "consistency-only", "execution_evidence": "unauthenticated"}
    require(args.attestation and args.attestation_sha256, "strict mode requires --attestation and --attestation-sha256")
    attestation, digest = read_document(args.attestation, args.attestation_sha256)
    keys(attestation, ("version", "plan_id", "report_sha256", "registry_sha256", "issuer", "verified_runs"), "attestation", ("provenance_hmac",))
    require(type(attestation["version"]) is int and attestation["version"] == 1, "unsupported attestation version")
    require(attestation["plan_id"] == plan["plan_id"] and attestation["report_sha256"] == report_sha256, "attestation does not bind this plan and report")
    require(attestation["registry_sha256"] == registry_sha256, "attestation does not bind this finding registry")
    require(nonempty(attestation["issuer"]), "missing attestation issuer")
    verified = strings(attestation["verified_runs"], "verified runs")
    declared = [item["execution"]["reference"] for item in (*report["checks"], *report["reviews"]) if item.get("execution")]
    require(set(verified) == set(declared), "attestation must cover each execution reference")
    require("provenance_hmac" in attestation, "strict mode requires an attestation provenance HMAC")
    require(is_digest(attestation["provenance_hmac"]), "invalid attestation provenance HMAC")
    key_env = getattr(args, "attestation_key_env", None) or "GATE_ATTESTATION_KEY"
    key = os.environ.get(key_env, "")
    require(bool(key), f"attestation key environment variable {key_env} is not set")
    bound = {"plan_id": attestation["plan_id"], "report_sha256": attestation["report_sha256"],
             "registry_sha256": attestation["registry_sha256"], "verified_runs": sorted(set(verified)),
             "issuer": attestation["issuer"], "version": attestation["version"]}
    expected = hmac.new(key.encode(), encoded(bound), hashlib.sha256).hexdigest()
    require(hmac.compare_digest(expected, attestation["provenance_hmac"]), "attestation provenance HMAC mismatch")
    return {"mode": "strict", "execution_evidence": "externally-attested", "issuer": attestation["issuer"], "attestation_sha256": digest}


def read_registry(path, trusted_sha):
    if path is None:
        return {}, None
    registry, digest = read_document(path, trusted_sha)
    keys(registry, ("version", "findings"), "registry")
    require(type(registry["version"]) is int and registry["version"] == 1, "unsupported registry version")
    return by_key(registry["findings"], "fingerprint", validate_finding), digest


def readiness(plan, report, registry):
    checks, reviews, findings = inspect_report(report, plan)
    blockers, gaps = [], []
    if not plan["paths"]:
        gaps.append("the comparison has no changed paths")
    for check_id in plan["required_checks"]:
        status = checks.get(check_id, {}).get("status")
        if status == "FAIL":
            blockers.append(f"required check failed: {check_id}")
        elif status != "PASS":
            gaps.append(f"required check missing a pass: {check_id}")
    optional_failures = [{"id": check["id"], "status": check["status"], "evidence": check["evidence"],
                          "finding_refs": check["finding_refs"]} for check in checks.values()
                         if check["id"] not in plan["required_checks"] and check["status"] in ("FAIL", "INCOMPLETE")]
    completed = [review for review in reviews.values() if review["status"] == "PASS"]
    roles = {review["role"] for review in completed}
    blockers.extend(f"review failed: {review['reviewer']}" for review in reviews.values() if review["status"] == "FAIL")
    for role in ("primary", "independent") if plan["require_independent"] else ("primary",):
        if role not in roles:
            gaps.append(f"missing completed {role} review")
    primary = {entry["path"] for review in completed if review["role"] == "primary"
               for entry in review["coverage"] if entry["status"] == "reviewed"}
    independent = {(boundary, entry["path"]) for review in completed if review["role"] == "independent"
                   for entry in review["coverage"] if entry["status"] == "reviewed" for boundary in entry["boundaries"]}
    gaps.extend(f"unreviewed primary path: {path}" for path in plan["paths"] if path not in primary)
    gaps.extend(f"missing independent coverage: {boundary} {path}" for boundary, paths in sorted(plan["independent_boundaries"].items())
                for path in paths if (boundary, path) not in independent)
    for identifier, issue in findings.items():
        if not (blocking(issue) or open_blocker(registry.get(identifier))):
            continue
        states = effective_states(issue)
        if "confirmed" in states:
            blockers.append(f"blocking finding: {issue['title']}")
        elif "unverified" in states:
            gaps.append(f"unverified blocking finding: {issue['title']}")
    severity_rank = {name: rank for rank, name in enumerate(("info", "low", "medium", "high", "critical"))}
    for identifier, issue in registry.items():
        if issue["state"] not in ("confirmed", "unverified"):
            continue
        reported = findings.get(identifier)
        if reported is None:
            gaps.append(f"open registry finding omitted: {issue['title']}")
        elif all(state == "resolved" for state in effective_states(reported)):
            continue
        elif all(state == "refuted" for state in effective_states(reported)):
            gaps.append(f"open registry finding downgraded in report: {issue['title']}")
        elif not open_blocker(reported) and "confirmed" not in effective_states(reported):
            gaps.append(f"open registry finding downgraded in report: {issue['title']}")
        elif severity_rank[reported["severity"]] < severity_rank[issue["severity"]]:
            gaps.append(f"open registry finding severity lowered in report: {issue['title']}")
    verdict = "FAIL" if blockers else "INCOMPLETE" if gaps else "PASS"
    require(report["verdict"] == verdict, f"reported verdict {report['verdict']} disagrees with {verdict}: {'; '.join(blockers + gaps)}")
    return {"verdict": verdict, "snapshot_id": plan["snapshot_id"], "blockers": blockers, "gaps": gaps, "optional_check_failures": optional_failures}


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
        command.add_argument("--strict", action="store_true")
        command.add_argument("--policy-sha256")
        command.add_argument("--min-risk", choices=RISKS, default="low")
        command.add_argument("--surface", choices=SURFACES, action="append", default=[])
        command.add_argument("--architecture", action="store_true")
        if name != "plan":
            command.add_argument("report")
            command.add_argument("--registry")
            command.add_argument("--registry-sha256")
            command.add_argument("--attestation")
            command.add_argument("--attestation-sha256")
            command.add_argument("--require-attestation-hmac", action="store_true")
            command.add_argument("--attestation-key-env")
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
            require(not (args.strict and args.registry) or args.registry_sha256, "strict registry requires --registry-sha256")
            require(not args.registry_sha256 or args.registry, "--registry-sha256 requires --registry")
            require(args.strict or not (args.attestation or args.attestation_sha256), "attestation flags require strict mode")
            report, report_sha256 = read_document(args.report)
            registry, registry_sha256 = read_registry(args.registry, args.registry_sha256)
            result = readiness(plan, report, registry)
            result["verification"] = authenticate_runs(args, plan, report, report_sha256, registry_sha256)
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
