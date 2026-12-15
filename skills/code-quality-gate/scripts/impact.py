#!/usr/bin/env python3
"""Changed-contract routing hypotheses for B4.

Lexical evidence over the exact diff between the pinned plan base and the
verified candidate tree. Signals are hypotheses for scheduling depth only:
they can raise the plan mode, never lower it, and graph edges are matched
against changed ranges without changing verifier routing. Binary, oversized,
symlinked, or otherwise unreadable files are explicit omissions, never
silently treated as unchanged. Stdlib only.
"""

import ast
import difflib
import json
import re
import stat
from pathlib import Path, PurePosixPath


MAX_BYTES = 512 * 1024
MAX_LINES = 5000

MODE_ORDER = ("FAST", "STANDARD", "DEEP", "ARCHITECTURE")
HIGH_SIGNALS = frozenset({
    "authorization", "tenant", "database", "private-data", "secrets", "ci", "execution",
})
# Per-file unknowns mean a changed contract could hide in unread diffed bytes;
# they raise the floor to DEEP like an oversized source does in make_plan.
_CONTENT_UNKNOWN = frozenset({
    "oversized", "binary", "symlink", "unreadable", "directory", "path-escape",
    "base-unavailable", "undecodable", "unparsed-python", "invalid-path",
})

# Mirror of SENSITIVE_IMPORTS in verify-report.py: importing one of these
# roots in changed Python code introduces execution capability.
SENSITIVE_IMPORT_ROOTS = frozenset({"subprocess", "ctypes", "socket", "importlib"})

_GUARD_WORDS = frozenset({
    "require", "check", "verify", "assert", "ensure", "must", "validate", "can", "has", "guard",
})
_AUTH_WORDS = frozenset({
    "permission", "permissions", "rbac", "authorize", "authorizes", "authorization",
    "authorise", "authorisation", "authz", "authenticate", "authenticated",
    "authenticates", "authentication",
})
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_HOOK = re.compile(r"\buse(?:Effect|LayoutEffect|State|Reducer|Memo|Callback)\s*\(")
_SQL_POLICY = re.compile(r"\b(?:create|alter|drop)\s+policy\b")
_SQL_USING = re.compile(r"\busing\s*\(")
_SQL_WITH_CHECK = re.compile(r"\bwith\s+check\b")
_SQL_GRANT = re.compile(r"\b(?:grant|revoke)\b.+\bon\b")
_SQL_AUTH_UID = re.compile(r"\bauth\s*\.\s*uid\s*\(")


def _posix(path):
    return str(path).replace("\\", "/")


def _words(identifier):
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", identifier)
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", spaced)
    return [word.lower() for word in re.split(r"[^A-Za-z0-9]+", spaced) if word]


def _as_lines(values):
    if values is None:
        return []
    if isinstance(values, str):
        return [values]
    try:
        return [item if isinstance(item, str) else str(item) for item in values]
    except TypeError:
        return [str(values)]


def _is_sql(path):
    return PurePosixPath(path).suffix.lower() == ".sql" or "migrations" in PurePosixPath(path).parts


def _py_import_roots(line):
    roots = []
    for group in re.findall(r"\bimport\s+([^;\n#]+)", line):
        for part in group.split(","):
            tokens = part.strip().split()
            if tokens:
                roots.append(tokens[0].split(".")[0])
    for group in re.findall(r"\bfrom\s+([A-Za-z_][\w.]*)\s+import\b", line):
        roots.append(group.split(".")[0])
    return roots


def signals(path, removed, added):
    """Return routing hypotheses for changed lines in one repository path.

    Direction is preserved by the caller in hunks; the signal set is the
    union over removed and added lines because adding a guard or a tenant
    filter needs the same specialist evidence as removing one.
    """
    found = set()
    posix = _posix(path)
    suffix = PurePosixPath(posix).suffix.lower()
    sql = _is_sql(posix)
    for line in _as_lines(removed) + _as_lines(added):
        for identifier in _IDENT.findall(line):
            words = _words(identifier)
            word_set = set(words)
            if word_set & _AUTH_WORDS:
                found.add("authorization")
            if (word_set & {"auth", "authn", "login", "signin"}) and (word_set & _GUARD_WORDS):
                found.add("authorization")
            if words[:2] == ["use", "auth"]:
                found.add("authorization")
            if "role" in word_set and (word_set & _GUARD_WORDS):
                found.add("authorization")
            if "tenant" in word_set or "tenants" in word_set:
                found.add("tenant")
            if word_set & {"tenantid", "tenantids", "schoolid", "schoolids", "workspaceid", "orgid"}:
                found.add("tenant")
            if "school" in word_set and "id" in word_set:
                found.add("tenant")
            if "workspace" in word_set and "id" in word_set:
                found.add("tenant")
            if (word_set & {"organization", "organisation", "org"}) and "id" in word_set:
                found.add("tenant")
            if any(words[index:index + 2] == ["service", "role"] for index in range(len(words) - 1)):
                # A service-role client bypasses row-level security by design.
                found.update({"database", "authorization"})
        lowered = line.lower()
        if "service_role" in lowered or "service-role" in lowered or "service role" in lowered:
            found.update({"database", "authorization"})
        if sql:
            if _SQL_POLICY.search(lowered) or "row level security" in lowered \
                    or re.search(r"\benable\s+rls\b", lowered) \
                    or _SQL_USING.search(lowered) or _SQL_WITH_CHECK.search(lowered) \
                    or _SQL_GRANT.search(lowered):
                found.add("database")
            if _SQL_AUTH_UID.search(lowered):
                found.update({"database", "authorization"})
        if suffix in {".tsx", ".jsx", ".ts", ".js", ".mts", ".cts", ".mjs", ".cjs"}:
            if _HOOK.search(line) or re.match(r"\s*\},\s*\[.*\]\s*\)", line):
                found.add("frontend")
        if suffix == ".py":
            if any(root in SENSITIVE_IMPORT_ROOTS for root in _py_import_roots(line)):
                found.add("execution")
            if "__import__(" in line or re.search(r"\bimportlib\s*\.\s*import_module\s*\(", line):
                found.add("execution")
    return sorted(found)


def _valid_relpath(path):
    if not isinstance(path, str) or not path or "\0" in path:
        return False
    pure = PurePosixPath(_posix(path))
    if pure.is_absolute() or not pure.parts:
        return False
    return not any(part in {"..", ".", ".git", ""} for part in pure.parts)


def _read_candidate(source, relative):
    target = source / relative
    if target.is_symlink():
        return None, "symlink"
    parent = source
    for part in PurePosixPath(relative).parts[:-1]:
        parent = parent / part
        if parent.is_symlink():
            return None, "symlink"
    try:
        resolved = target.resolve()
    except OSError:
        return None, "unreadable"
    if not resolved.is_relative_to(source):
        return None, "path-escape"
    if not target.exists():
        return b"", None
    if target.is_dir():
        return None, "directory"
    try:
        if not stat.S_ISREG(target.stat().st_mode):
            return None, "unreadable"
        if target.stat().st_size > MAX_BYTES:
            return None, "oversized"
        with target.open("rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except OSError:
        return None, "unreadable"
    if len(data) > MAX_BYTES:
        return None, "oversized"
    return data, None


def _read_base(workspace, source, base, relative):
    spec = f"{base}:{relative}"
    try:
        size = int(workspace.git_bytes(source, "cat-file", "-s", spec).decode().strip())
    except (ValueError, OSError):
        return b"", None  # No blob at the pinned base: the file is new.
    if size > MAX_BYTES:
        return None, "oversized"
    try:
        return workspace.git_bytes(source, "cat-file", "blob", spec), None
    except (ValueError, OSError):
        return None, "base-unavailable"


def _split_lines(text):
    if not text:
        return []
    lines = [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]
    if lines and text.endswith(("\n", "\r")):
        lines.pop()
    return lines


def _decode(data):
    try:
        return data.decode("utf-8"), False
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace"), True


def _sensitive_import_ranges(text):
    """Line ranges of sensitive-root import statements, or None if unparsable."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return None
    ranges = []
    for node in ast.walk(tree):
        roots = []
        if isinstance(node, ast.Import):
            roots = [alias.name.split(".")[0] for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots = [node.module.split(".")[0]]
        if any(root in SENSITIVE_IMPORT_ROOTS for root in roots):
            ranges.append((node.lineno, getattr(node, "end_lineno", node.lineno)))
    return ranges


def _intersects(start, count, ranges):
    if not count:
        return False
    end = start + count - 1
    return any(low <= end and start <= high for low, high in ranges)


def _edge_touches(edge, path, old_start, old_count, new_start, new_count):
    for path_key, line_key in (("from_path", "from_line"), ("to_path", "to_line")):
        if edge.get(path_key) != path:
            continue
        line = edge.get(line_key)
        if type(line) is not int:
            continue
        if old_count and old_start <= line < old_start + old_count:
            return True
        if new_count and new_start <= line < new_start + new_count:
            return True
    return False


def analyze(plan, source, graph=None):
    """Diff each planned path between the pinned base and the verified source.

    Input: production plan dict, verified candidate tree (Path), normalized
    graph dict from oq_graph.collect (may be None/unavailable).
    Behavior: base blobs come from the pinned plan snapshot base via Git in
    the source tree; absent candidates are deletions and absent base blobs
    are additions. The returned mode is the plan mode raised by signals,
    never lowered. Graph edges never change routing; they are only attached
    to hunks whose old or new ranges they touch.
    Output: {"mode", "signals", "hunks", "omissions", "affected_edges"}.
    """
    if not isinstance(plan, dict):
        raise ValueError("plan must be a dict")
    import review_workspace as workspace

    source = Path(source)
    if not source.is_dir():
        raise ValueError(f"verified source tree is missing: {source}")
    source = source.resolve()

    omissions = []
    content_unknown = False

    def omit(message):
        nonlocal content_unknown
        omissions.append(message)
        if message.split(":", 1)[0] in _CONTENT_UNKNOWN:
            content_unknown = True

    paths = plan.get("paths")
    if not isinstance(paths, list):
        omissions.append("plan-paths-missing")
        paths = []

    snapshot = plan.get("snapshot") if isinstance(plan.get("snapshot"), dict) else {}
    base = snapshot.get("base")
    if not isinstance(base, str) or not base.strip():
        base = None
    is_git = (source / ".git").exists()
    # Verify the pinned base commit resolves once; only then may a missing
    # blob for a path be read as "new file" rather than unknown base.
    base_ok = base is not None and is_git
    if base_ok:
        try:
            workspace.git_bytes(source, "cat-file", "-e", f"{base}^{{commit}}")
        except (ValueError, OSError):
            base_ok = False

    graph_edges = []
    graph_coverage = {"status": "unavailable", "qualified": False,
                      "contract_version": None, "languages": []}
    if not isinstance(graph, dict):
        omissions.append("graph-unavailable")
    else:
        graph_edges = [edge for edge in (graph.get("edges") or []) if isinstance(edge, dict)]
        graph_status = graph.get("status")
        if graph_status not in ("complete", "partial", "unavailable"):
            graph_status = "unavailable"
        raw_coverage = graph.get("coverage") if isinstance(graph.get("coverage"), dict) else {}
        graph_languages = raw_coverage.get("languages")
        if (not isinstance(graph_languages, list)
                or not all(isinstance(item, str) and item.strip() for item in graph_languages)):
            graph_languages = []
        else:
            graph_languages = [item.strip() for item in graph_languages]
        graph_version = raw_coverage.get("contract_version")
        if not isinstance(graph_version, str) or not graph_version.strip():
            graph_version = graph.get("version") if isinstance(graph.get("version"), str) else None
        graph_coverage = {
            "status": graph_status,
            "qualified": (graph_status == "complete" and raw_coverage.get("status") == "complete"
                          and raw_coverage.get("qualified") is True),
            "contract_version": graph_version,
            "languages": sorted(set(graph_languages)),
        }
        if graph_status == "unavailable":
            omissions.append("graph-unavailable")
        elif graph_status == "partial":
            omissions.append("graph-partial")

    hunks = []
    all_signals = set()
    affected = []
    affected_keys = set()

    for raw_path in paths:
        if not _valid_relpath(raw_path):
            omit(f"invalid-path:{raw_path}")
            continue
        path = str(PurePosixPath(_posix(raw_path)))

        candidate, error = _read_candidate(source, path)
        if error is not None:
            omit(f"{error}:{path}")
            continue
        if not base_ok:
            omit(f"base-unavailable:{path}")
            continue
        base_data, base_error = _read_base(workspace, source, base, path)
        if base_error is not None:
            omit(f"{base_error}:{path}")
            continue
        if b"\0" in candidate[:8192] or b"\0" in base_data[:8192]:
            omit(f"binary:{path}")
            continue

        old_text, old_undecodable = _decode(base_data)
        new_text, new_undecodable = _decode(candidate)
        if old_undecodable or new_undecodable:
            omit(f"undecodable:{path}")
            continue
        old_lines = _split_lines(old_text)
        new_lines = _split_lines(new_text)
        if len(old_lines) > MAX_LINES or len(new_lines) > MAX_LINES:
            omit(f"oversized:{path}")
            continue

        old_ranges = new_ranges = []
        if PurePosixPath(path).suffix.lower() == ".py":
            parsed_old = _sensitive_import_ranges(old_text)
            parsed_new = _sensitive_import_ranges(new_text)
            if parsed_old is None or parsed_new is None:
                omit(f"unparsed-python:{path}")
            old_ranges = parsed_old or []
            new_ranges = parsed_new or []

        matcher = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
        for _tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if _tag == "equal":
                continue
            removed = old_lines[i1:i2]
            added = new_lines[j1:j2]
            hunk_signals = set(signals(path, removed, added))
            if (_intersects(i1 + 1, i2 - i1, old_ranges)
                    or _intersects(j1 + 1, j2 - j1, new_ranges)):
                hunk_signals.add("execution")
            matched = [dict(edge) for edge in graph_edges
                       if _edge_touches(edge, path, i1 + 1, i2 - i1, j1 + 1, j2 - j1)]
            hunks.append({
                "path": path,
                "old_start": i1 + 1,
                "old_count": i2 - i1,
                "new_start": j1 + 1,
                "new_count": j2 - j1,
                "removed": removed,
                "added": added,
                "signals": sorted(hunk_signals),
                "edges": matched,
            })
            all_signals.update(hunk_signals)
            for edge in matched:
                key = json.dumps(edge, sort_keys=True, separators=(",", ":"))
                if key not in affected_keys:
                    affected_keys.add(key)
                    affected.append(edge)

    plan_mode = plan.get("mode")
    if plan_mode not in MODE_ORDER:
        omissions.append("plan-mode-unknown")
        plan_mode = "DEEP"
    mode = plan_mode
    if all_signals & HIGH_SIGNALS or content_unknown:
        floor = "DEEP"
    elif all_signals:
        floor = "STANDARD"
    else:
        floor = "FAST"
    if MODE_ORDER.index(floor) > MODE_ORDER.index(mode):
        mode = floor

    return {
        "mode": mode,
        "signals": sorted(all_signals),
        "hunks": hunks,
        "omissions": omissions,
        "affected_edges": affected,
        "graph_coverage": graph_coverage,
    }
