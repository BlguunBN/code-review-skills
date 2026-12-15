#!/usr/bin/env python3
"""Finding normalization for the unified review CLI. Requires Python 3.11.

Owns finding construction, tool output parsers with schema validation,
deduplication that preserves every occurrence, merge semantics, and
coverage extraction from reviewer evidence. Stdlib only.
"""

import hashlib
import os
import tempfile
import importlib.util
import json
from pathlib import Path, PurePosixPath
import re

HERE = Path(__file__).resolve().parent
VERIFIER = HERE / "verify-report.py"
VERIFIER_SPEC = importlib.util.spec_from_file_location("gate_verifier_findings", VERIFIER)
gate = importlib.util.module_from_spec(VERIFIER_SPEC)
VERIFIER_SPEC.loader.exec_module(gate)

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
STATE_RANK = {"refuted": 0, "resolved": 1, "unverified": 2, "confirmed": 3}
COVERAGE_KEYS = ("files_reviewed", "reviewed_files", "scanned_files", "coverage_paths", "coverage")


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write((json.dumps(value, indent=2) + "\n").encode())
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def relpath(value, repo):
    text = str(value or "").replace("\\", "/")
    path = Path(text)
    if path.is_absolute():
        try:
            text = path.resolve().relative_to(Path(repo).resolve()).as_posix()
        except ValueError:
            return "external/" + (path.name or "unknown")
    parts = [part for part in PurePosixPath(text).parts if part not in (".", "", "/")]
    if ".." in parts:
        return "external/" + (PurePosixPath(text).name or "unknown")
    text = "/".join(parts) if parts else "unknown"
    if ":" in text.split("/")[0]:
        text = PurePosixPath(text).name or "unknown"
    return text


def occurrence_id(fingerprint, occurrence):
    material = "|".join((fingerprint, str(occurrence.get("source", "")),
                         str(occurrence.get("native_id") or ""), str(occurrence.get("line", ""))))
    return hashlib.sha256(material.encode()).hexdigest()


def make_finding(rule, path, symbol, line, title, impact, evidence, remediation, severity, category, cwe=None, source="", native_id=None):
    severity = severity if severity in SEVERITY_ORDER else "medium"
    line_number = max(1, int(line or 1))
    occurrence = {"line": line_number, "source": str(source or rule).split(":", 1)[0]}
    if native_id:
        occurrence["native_id"] = str(native_id)[:200]
    finding = {"rule": str(rule), "path": path, "symbol": str(symbol), "line": line_number,
               "title": str(title)[:200] or str(rule), "impact": str(impact), "evidence": str(evidence),
               "remediation": str(remediation), "severity": severity, "state": "unverified",
               "category": category, "blocking": False,
               "occurrences": [occurrence]}
    if cwe and re.fullmatch(r"CWE-[1-9][0-9]*", cwe):
        finding["cwe"] = cwe
    finding["fingerprint"] = gate.finding_id(finding)
    occurrence["id"] = occurrence_id(finding["fingerprint"], occurrence)
    finding["blocking"] = gate.blocking(finding)
    return finding


def is_material(finding):
    """True when a finding requires an independent challenge (V5 D3)."""
    if not isinstance(finding, dict):
        return False
    severity = finding.get("severity")
    if isinstance(severity, str) and severity.strip().lower() in ("high", "critical"):
        return True
    if finding.get("blocking") is True:
        return True
    try:
        return bool(gate.blocking(finding))
    except Exception:  # noqa: BLE001 - malformed findings are not material by gate alone
        return False


def _occurrence_key(item):
    return (item.get("line"), item.get("source"), item.get("native_id") or "")


def union_occurrences(current, incoming):
    by_key = {_occurrence_key(item): item for item in current.get("occurrences", [])}
    merged = list(current.get("occurrences", []))
    for item in incoming.get("occurrences", []):
        key = _occurrence_key(item)
        if key in by_key:
            existing = by_key[key]
            if item.get("state") and STATE_RANK.get(item["state"], 2) > STATE_RANK.get(existing.get("state", "unverified"), 2):
                existing["state"] = item["state"]
            for field in ("native_id", "id"):
                if item.get(field) and not existing.get(field):
                    existing[field] = item[field]
        else:
            by_key[key] = dict(item)
            merged.append(by_key[key])
    merged.sort(key=lambda item: (item.get("line", 0), str(item.get("source", "")), str(item.get("native_id") or "")))
    current["occurrences"] = merged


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
            union_occurrences(current, finding)
            note = f" Duplicate report merged (same rule/path/symbol); reported again at line {finding['line']}."
            if note.strip() not in current["evidence"]:
                current["evidence"] += note
    return [merged[key] for key in order]


def merge_finding(merged, finding):
    current = merged.get(finding["fingerprint"])
    if current is None:
        merged[finding["fingerprint"]] = dict(finding)
        return
    replacement = None
    if STATE_RANK.get(finding["state"], 2) > STATE_RANK.get(current["state"], 2):
        replacement = dict(finding)
    elif current["state"] == "unverified" and finding["state"] in ("resolved", "refuted"):
        # A later resolved/refuted copy (triage or ingested review) settles an unverified copy.
        replacement = dict(finding)
    target = replacement if replacement is not None else current
    if SEVERITY_ORDER.get(finding["severity"], 2) > SEVERITY_ORDER.get(current["severity"], 2):
        target["severity"] = finding["severity"]
    if finding.get("category") == "security" or current.get("category") == "security":
        target["category"] = "security"
    union_occurrences(target, current)
    union_occurrences(target, finding)
    target["blocking"] = gate.blocking(target)
    merged[finding["fingerprint"]] = target


def map_severity(value, default="medium"):
    text = str(value or "").lower()
    for name in ("critical", "high", "medium", "low", "info", "informational", "error", "warning"):
        if name == text or name in text:
            return {"informational": "info", "error": "high", "warning": "medium"}.get(name, name)
    return default


def require(condition, message):
    if not condition:
        raise ValueError(message)


def parse_gitleaks(data, repo):
    require(isinstance(data, list), "gitleaks output must be a JSON list")
    findings = []
    for item in data:
        require(isinstance(item, dict), "gitleaks findings must be objects")
        rule = item.get("RuleID") or "unknown"
        file = relpath(item.get("File"), repo)
        line = item.get("StartLine") or 1
        findings.append(make_finding(f"gitleaks:{rule}", file, rule, line, f"Possible secret ({rule})",
                                     "A credential may be exposed in source or history.",
                                     f"{item.get('Description', 'Secret-like content detected.')} at {file}:{line}; matched material redacted.",
                                     "Rotate the credential, remove it from history, and load secrets from an approved source.",
                                     "high", "security", source="gitleaks",
                                      native_id=item.get("Fingerprint") or f"{rule}:{line}:{item.get('StartColumn', '')}"))
    return findings


def parse_osv(data, repo):
    require(isinstance(data, dict) and isinstance(data.get("results"), list), "osv-scanner output must be an object with a results list")
    findings = []
    for result in data["results"]:
        require(isinstance(result, dict), "osv-scanner results must be objects")
        source_path = ((result.get("source") or {}).get("path")) or "osv-scanner/results"
        packages = result.get("packages", [])
        require(isinstance(packages, list), "osv-scanner packages must be a list")
        for wrapped in packages:
            require(isinstance(wrapped, dict), "osv-scanner packages must be objects")
            package = wrapped.get("package") or {}
            name, version = package.get("name", "unknown"), package.get("version", "")
            vulnerabilities = wrapped.get("vulnerabilities", [])
            require(isinstance(vulnerabilities, list), "osv-scanner vulnerabilities must be a list")
            for vuln in vulnerabilities:
                require(isinstance(vuln, dict), "osv-scanner vulnerabilities must be objects")
                vid = vuln.get("id") or (vuln.get("aliases") or ["unknown"])[0]
                severity = map_severity(((vuln.get("database_specific") or {}).get("severity")), "high")
                findings.append(make_finding(f"osv:{vid}", relpath(source_path, repo), name, 1,
                                             str(vuln.get("summary") or vid)[:200],
                                             "Known vulnerability in a dependency.",
                                             f"{name}@{version} matches {vid}.",
                                             "Upgrade the dependency to a fixed version.",
                                             severity, "security", source="osv-scanner", native_id=str(vid)))
    return findings


def parse_semgrep(data, repo):
    require(isinstance(data, dict) and isinstance(data.get("results"), list), "semgrep output must be an object with a results list")
    require(not data.get("errors"), "semgrep reported errors; results may be partial")
    findings = []
    for item in data["results"]:
        require(isinstance(item, dict), "semgrep results must be objects")
        check = item.get("check_id", "unknown")
        extra = item.get("extra") or {}
        require(isinstance(extra, dict), "semgrep result extra must be an object")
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
                                     "security" if match else "quality", match.group(0) if match else None,
                                     source="semgrep"))
    return findings


def parse_zizmor(data, repo):
    require(isinstance(data, list), "zizmor output must be a JSON list")
    findings = []
    for item in data:
        require(isinstance(item, dict), "zizmor findings must be objects")
        ident = item.get("ident") or item.get("id") or "unknown"
        desc = str(item.get("desc") or item.get("description") or item.get("title") or ident)
        locations = item.get("locations") or ([item["location"]] if item.get("location") else [])
        require(isinstance(locations, list), "zizmor locations must be a list")
        dict_locations = [loc for loc in locations if isinstance(loc, dict)] or [{}]
        for location in dict_locations:
            row = location.get("row", location.get("line", 0))
            line = (row + 1) if location.get("row") is not None else row or 1
            file = relpath(location.get("path") or item.get("path") or ".github/workflows", repo)
            findings.append(make_finding(f"zizmor:{ident}", file, ident, line, desc[:200],
                                         "CI workflow security finding.",
                                         f"{ident}: {desc}",
                                         "Apply the zizmor remediation for this workflow check.",
                                         map_severity(item.get("severity"), "medium"), "security", source="zizmor",
                                          native_id=f"{ident}:{location.get('row', location.get('line', ''))}"))
    return findings


def _finding_file(node):
    return node.get("path") or node.get("file") or node.get("filePath")


def _is_finding_node(node, source):
    rule = node.get("rule") or node.get("ruleId") or node.get("rule_id") or node.get("check_id")
    return bool(rule and _finding_file(node)
                and ("title" in node or "message" in node or "severity" in node or source in ("openqodex", "deepsec")))


BAD_STATUSES = {"incomplete", "partial", "error", "failed", "truncated"}


def _ruleish(node):
    return node.get("rule") or node.get("ruleId") or node.get("rule_id") or node.get("check_id") or node.get("id")


def generic_parse(data, repo, source, strict=True):
    partial = False
    if isinstance(data, list):
        pass
    elif isinstance(data, dict):
        status = str(data.get("status") or data.get("state") or "").strip().lower()
        if status in BAD_STATUSES:
            if strict:
                raise ValueError(f"{source} reported incomplete status: {status}")
            partial = True
        list_keys = [key for key in ("findings", "results", "issues") if isinstance(data.get(key), list)]
        require(bool(list_keys), f"{source} output has no findings list")
    else:
        raise ValueError(f"{source} output must be an object or list")
    found = []
    stack = [data]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            if _ruleish(node) and _finding_file(node) and not _is_finding_node(node, source):
                if strict:
                    raise ValueError(f"{source} output contains a partial finding record")
                partial = True
                continue
            if _is_finding_node(node, source):
                rule = node.get("rule") or node.get("ruleId") or node.get("rule_id") or node.get("check_id")
                file = _finding_file(node)
                line = node.get("line") or (node.get("start") or {}).get("line", 1) if isinstance(node.get("start"), dict) else node.get("line", 1)
                title = str(node.get("title") or node.get("message") or rule).splitlines()[0][:200]
                found.append(make_finding(f"{source}:{rule}", relpath(file, repo), str(node.get("symbol") or rule), line,
                                          title, str(node.get("impact") or "Reviewer finding."),
                                          str(node.get("evidence") or title),
                                          str(node.get("remediation") or "Review and remediate."),
                                          map_severity(node.get("severity"), "medium"),
                                          "security" if node.get("category") == "security" else "quality",
                                          source=source, native_id=node.get("id") or node.get("fingerprint") or node.get("ruleId")))
            stack.extend(node.values())
    if isinstance(data, list) and data and not found:
        if strict:
            raise ValueError(f"{source} output list contained no recognizable findings")
        partial = True
    return found, partial


def generic_findings(data, repo, source):
    found, _partial = generic_parse(data, repo, source, strict=True)
    return found


def parse_openqodex(data, repo):
    return generic_findings(data, repo, "openqodex")


def parse_deepsec(data, repo):
    return generic_findings(data, repo, "deepsec")


def parse_v5(data, repo):
    found, _partial = generic_parse(data, repo, "review-v5", strict=False)
    return found


def _add_coverage_value(values, value, repo):
    if isinstance(value, str) and value:
        values.add(relpath(value, repo))
    elif isinstance(value, dict):
        target = value.get("path") or value.get("file") or value.get("filePath")
        if target:
            values.add(relpath(target, repo))


COVERAGE_OK_STATUSES = {"covered", "reviewed", "complete", "completed", "passed", "pass", "scanned"}


def _coverage_status_ok(value):
    if value is True:
        return True
    if isinstance(value, str):
        return value.strip().lower() in COVERAGE_OK_STATUSES
    if isinstance(value, dict):
        return str(value.get("status") or "").strip().lower() in COVERAGE_OK_STATUSES
    return False


def extract_coverage_paths(data, repo):
    covered = set()
    stack = [data]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            for key in COVERAGE_KEYS:
                if key not in node:
                    continue
                value = node[key]
                if isinstance(value, list):
                    for entry in value:
                        _add_coverage_value(covered, entry, repo)
                elif isinstance(value, dict):
                    for entry_key, entry_value in value.items():
                        if _coverage_status_ok(entry_value):
                            covered.add(relpath(entry_key, repo))
            stack.extend(node.values())
    return covered


COVERAGE_RECORD_KEYS = ("coverage_records", "boundaries_checked", "security_coverage", "coverage")


def _record_status(value):
    text = str(value or "").strip().lower()
    if text in COVERAGE_OK_STATUSES or text in ("reviewed",):
        return "reviewed"
    if text == "omitted":
        return "omitted"
    return "incomplete"


def extract_coverage_records(data, repo):
    """Explicit (path, boundary, status) records only. Finding nodes never credit."""
    records = []

    def add(path_value, boundary, status_value):
        if path_value and isinstance(boundary, str) and boundary.strip():
            records.append({"path": relpath(path_value, repo), "boundary": boundary.strip(),
                            "status": _record_status(status_value)})

    def collect(value):
        if isinstance(value, list):
            for entry in value:
                if not isinstance(entry, dict):
                    continue
                path_value = _finding_file(entry)
                status_value = entry.get("status") or entry.get("state")
                boundaries = entry.get("boundaries")
                if isinstance(boundaries, list):
                    for boundary in boundaries:
                        add(path_value, boundary, status_value or "reviewed")
                else:
                    add(path_value, entry.get("boundary") or entry.get("surface"), status_value)
        elif isinstance(value, dict):
            for path_value, sub in value.items():
                if isinstance(sub, dict):
                    for boundary, status_value in sub.items():
                        add(path_value, boundary, status_value if isinstance(status_value, str) else "reviewed")
                elif isinstance(sub, list):
                    for boundary in sub:
                        add(path_value, boundary, "reviewed")

    def walk(node):
        if isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, dict):
            for key in COVERAGE_RECORD_KEYS:
                if key in node:
                    collect(node[key])
            for key, item in node.items():
                if key not in COVERAGE_RECORD_KEYS:
                    walk(item)

    walk(data)
    seen, unique = set(), []
    for record in records:
        marker = (record["path"], record["boundary"], record["status"])
        if marker not in seen:
            seen.add(marker)
            unique.append(record)
    return unique


PARSERS = {"gitleaks": parse_gitleaks, "osv-scanner": parse_osv, "semgrep": parse_semgrep,
           "zizmor": parse_zizmor, "openqodex": parse_openqodex, "deepsec": parse_deepsec, "review-v5": parse_v5}
