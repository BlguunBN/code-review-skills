"""Deterministic bounded review packet (V5 B5).

pack() compiles plan + graph + impact analysis + verified source excerpts
into one canonical UTF-8 JSON packet (version 1). The packet contains only
content-addressed identity (plan_id, snapshot_id): graph generation, timing
and run identity are excluded so identical inputs always produce identical
bytes. Excerpts are operator-allowlisted candidate text labelled untrusted;
excluded or forbidden paths contribute metadata only. When the packet
exceeds the byte limit, whole lowest-ranked items are dropped and counted
as omissions; if even the metadata skeleton exceeds the limit, ValueError
is raised. Graph output never changes routing here — it is ranked evidence.
"""
import fnmatch
import hashlib
import json
import os
import re
from collections import Counter
from pathlib import Path, PurePath, PurePosixPath

MAX_SOURCE_BYTES = 512 * 1024
CONTEXT_LINES = 3
_MODE_ORDER = ("FAST", "STANDARD", "DEEP", "ARCHITECTURE")
_FORBIDDEN_SUFFIX_NAMES = {"pem", "key", "p12", "pfx", "keystore", "jks"}
_FORBIDDEN_BASENAMES = {".netrc", ".npmrc"}
_FORBIDDEN_PARTS = {".git", ".openqodex", ".aws", ".ssh", ".gnupg", "secrets"}
_FORBIDDEN_PREFIXES = ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")
_FORBIDDEN_WORDS = ("credential", "secret", "password", "passwd", "api_key", "apikey")
_HIGH_SIGNALS = {"authorization", "tenant", "database", "private-data", "secrets"}
_DATA_KINDS = {"reads", "read", "writes", "write", "flows", "flow", "dataflow", "data"}


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _valid_relpath(path):
    if not isinstance(path, str) or not path or "\\" in path or "\0" in path:
        return False
    if PurePath(path).drive:  # Windows drive/UNC forms are not repo-relative POSIX
        return False
    parts = PurePosixPath(path).parts
    if not parts or PurePosixPath(path).is_absolute():
        return False
    if "/".join(parts) != path:  # reject non-canonical ./, //, trailing /
        return False
    return all(part not in ("..", ".", "") for part in parts)


def _forbidden(path):
    parts = tuple(part.lower() for part in PurePosixPath(path).parts)
    if any(part in _FORBIDDEN_PARTS for part in parts):
        return True
    basename = parts[-1] if parts else ""
    if basename.startswith(".env") or basename.endswith(".env"):
        return True
    if basename in _FORBIDDEN_BASENAMES:
        return True
    if any(suffix in _FORBIDDEN_SUFFIX_NAMES for suffix in basename.split(".")[1:]):
        return True
    if any(basename.startswith(prefix) for prefix in _FORBIDDEN_PREFIXES):
        return True
    return any(word in basename for word in _FORBIDDEN_WORDS)


def _allowed(path, allow):
    for pattern in allow:
        if fnmatch.fnmatchcase(path, pattern):
            return True
        if pattern.endswith("/") and path.startswith(pattern):
            return True
    return False


def _is_link(path):
    # Path.is_symlink() misses Windows junctions; the reparse-point file
    # attribute catches both junctions and symlinks there.
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if is_junction is not None:
        try:
            if is_junction():
                return True
        except OSError:
            pass
    try:
        return bool(os.lstat(path).st_file_attributes & 0x400)  # FILE_ATTRIBUTE_REPARSE_POINT
    except (OSError, AttributeError):
        return False


def _has_symlink_component(root, parts):
    current = root
    for part in parts:
        current = current / part
        if _is_link(current):
            return True
    return False


def _source_lines(source, path):
    """Return (lines, omission_reason). Absent candidate is a deletion: ([], None)."""
    if source is None:
        return [], None
    root = Path(source).resolve()
    parts = PurePosixPath(path).parts
    if _has_symlink_component(root, parts):
        return None, f"excerpt-unreadable:{path}"
    target = root.joinpath(*parts)
    try:
        resolved = target.resolve()
    except OSError:
        return None, f"excerpt-unreadable:{path}"
    if not resolved.is_relative_to(root):
        return None, f"excerpt-unreadable:{path}"
    if not target.exists():
        return [], None
    if not target.is_file():
        return None, f"excerpt-unreadable:{path}"
    try:
        if target.stat().st_size > MAX_SOURCE_BYTES:
            return None, f"excerpt-unreadable:{path}"
        text = target.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None, f"excerpt-unreadable:{path}"
    if text == "":
        return [], None
    lines = [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]
    if lines and lines[-1] == "":
        lines.pop()  # trailing-newline fragment is not a line
    return lines, None


def _edge_category(edge):
    tokens = [token for token in re.split(r"[^a-z]+", edge["kind"].lower()) if token]
    if any(token.startswith("test") for token in tokens):
        return 3
    if any(token in _DATA_KINDS or token.startswith("data") for token in tokens):
        return 2
    if edge["confidence"] == "certain":
        return 1
    if edge["confidence"] == "likely":
        return 4
    return 6


def _sanitize_reason(reason):
    # Omission strings from producers embed paths (e.g. "binary:.env.local");
    # forbidden paths must not echo into the packet even as metadata here.
    def repl(match):
        token = match.group(0)
        head, sep, tail = token.partition(":")
        if sep and _valid_relpath(tail) and _forbidden(tail):
            return f"{head}:<redacted>"
        if _valid_relpath(token) and _forbidden(token):
            return "<redacted>"
        return token

    return re.sub(r"[A-Za-z0-9_./-]+(?::[A-Za-z0-9_./-]+)?", repl, reason)


def _reason_of(item):
    if isinstance(item, str):
        return _sanitize_reason(item)
    if isinstance(item, dict) and isinstance(item.get("reason"), str):
        return _sanitize_reason(item["reason"])
    return _sanitize_reason(_canonical(item).decode("utf-8"))


def _collect_omissions(omissions, value, invalid_reason):
    if value is None:
        return
    if not isinstance(value, list):
        omissions[invalid_reason] += 1
        return
    for item in value:
        omissions[_reason_of(item)] += 1


def _str_list(value):
    return sorted({item for item in value if isinstance(item, str)}) if isinstance(value, list) else []


def receipt(graph, packet_bytes):
    """Separate receipt data: volatile graph identity lives here, never in the packet."""
    generation = graph.get("generation") if isinstance(graph, dict) else None
    return {"generation": generation,
            "packet_sha256": hashlib.sha256(packet_bytes).hexdigest()}


def _graph_coverage(graph):
    status = graph.get("status") if isinstance(graph, dict) else "unavailable"
    if status not in ("complete", "partial", "unavailable"):
        status = "unavailable"
    raw = graph.get("coverage") if isinstance(graph, dict) and isinstance(graph.get("coverage"), dict) else {}
    languages = raw.get("languages") if isinstance(raw.get("languages"), list) else []
    if not all(isinstance(item, str) and item.strip() for item in languages):
        languages = []
    version = raw.get("contract_version")
    if not isinstance(version, str) or not version.strip():
        version = graph.get("version") if isinstance(graph, dict) and isinstance(graph.get("version"), str) else None
    return {"status": status,
            "qualified": (status == "complete" and raw.get("status") == "complete"
                          and raw.get("qualified") is True),
            "contract_version": version,
            "languages": sorted(set(item.strip() for item in languages))}


def pack(plan, graph, analysis, source, allow, limit=32768):
    """Compile the version 1 packet. Returns canonical UTF-8 bytes of length <= limit."""
    return pack_with_stats(plan, graph, analysis, source, allow, limit=limit)[0]


def pack_with_stats(plan, graph, analysis, source, allow, limit=32768):
    """Compile the packet and return ``(bytes, deterministic_stats)``."""
    if not isinstance(plan, dict):
        raise ValueError("plan must be a dict")
    for field in ("plan_id", "snapshot_id"):
        if not isinstance(plan.get(field), str) or not plan[field]:
            raise ValueError(f"plan.{field} must be a non-empty string")
    if not isinstance(analysis, dict):
        raise ValueError("analysis must be a dict")
    if type(limit) is not int or limit <= 0:
        raise ValueError("limit must be a positive int")
    if source is not None:
        try:
            source_is_dir = Path(source).is_dir()
        except TypeError:
            raise ValueError("source must be an existing directory or None") from None
        if not source_is_dir:
            raise ValueError("source must be an existing directory or None")
    if allow is None:
        allow = []
    if isinstance(allow, str):
        allow = [allow]
    allow = [pattern for pattern in allow if isinstance(pattern, str)] if isinstance(allow, (list, tuple)) else []

    omissions = Counter()
    if not isinstance(graph, dict):
        graph = {"status": "unavailable", "version": None, "generation": None,
                 "inventory_sha256": None, "edges": [], "omissions": []}
        omissions["graph-invalid"] += 1
    _collect_omissions(omissions, graph.get("omissions"), "graph-omissions-invalid")
    _collect_omissions(omissions, analysis.get("omissions"), "analysis-omissions-invalid")

    plan_mode = plan.get("mode") if plan.get("mode") in _MODE_ORDER else None
    analysis_mode = analysis.get("mode") if analysis.get("mode") in _MODE_ORDER else None
    if analysis_mode is None:
        omissions["analysis-mode-unknown"] += 1
    if plan_mode is None:
        omissions["plan-mode-unknown"] += 1
    candidates = [value for value in (plan_mode, analysis_mode) if value is not None]
    mode = max(candidates, key=_MODE_ORDER.index) if candidates else "STANDARD"

    graph_version = graph.get("version")
    if graph_version is not None and not isinstance(graph_version, str):
        omissions["graph-version-invalid"] += 1
        graph_version = None
    inventory = graph.get("inventory_sha256")
    if inventory is not None and not isinstance(inventory, str):
        omissions["graph-inventory-invalid"] += 1
        inventory = None
    if analysis.get("signals") is not None and not isinstance(analysis.get("signals"), list):
        omissions["analysis-signals-invalid"] += 1
    packet_signals = _str_list(analysis.get("signals"))

    items = []  # {rank, path, line, tie, kind, payload}
    anchors = []
    if analysis.get("hunks") is not None and not isinstance(analysis.get("hunks"), list):
        omissions["analysis-hunks-invalid"] += 1
    hunks = analysis.get("hunks") if isinstance(analysis.get("hunks"), list) else []
    for hunk in hunks:
        if not isinstance(hunk, dict) or not _valid_relpath(hunk.get("path")):
            omissions["anchor-invalid"] += 1
            continue
        path = hunk["path"]
        counts = (hunk.get("old_start"), hunk.get("old_count"),
                  hunk.get("new_start"), hunk.get("new_count"))
        if any(type(value) is not int or value < 0 for value in counts) or counts[0] < 1 or counts[2] < 1:
            omissions["anchor-invalid"] += 1
            continue
        hunk_signals = _str_list(hunk.get("signals"))
        anchors.append({"path": path, "old_start": counts[0], "old_count": counts[1],
                        "new_start": counts[2], "new_count": counts[3], "signals": hunk_signals})
        if _forbidden(path):
            omissions["excerpt-forbidden"] += 1
            continue
        if not _allowed(path, allow):
            omissions[f"excerpt-excluded:{path}"] += 1
            continue
        lines, reason = _source_lines(source, path)
        if reason is not None:
            omissions[reason] += 1
            lines = []
        anchor0 = counts[2] - 1
        lo = max(0, anchor0 - CONTEXT_LINES)
        hi = min(len(lines), anchor0 + counts[3] + CONTEXT_LINES)
        removed = hunk.get("removed")
        removed = [line for line in removed if isinstance(line, str)] if isinstance(removed, list) else []
        payload = {"path": path, "trust": "untrusted",
                   "old": {"start_line": counts[0], "lines": removed},
                   "new": {"start_line": lo + 1, "lines": lines[lo:hi]}}
        # Rank 0: high-signal changed contract (guard/tenant/database/...).
        # Other changed hunks rank 5, after likely callers; other edges rank 6.
        rank = 0 if _HIGH_SIGNALS & set(hunk_signals) else 5
        sort_line = counts[2] if counts[3] else counts[0]
        items.append({"rank": rank, "path": path, "line": sort_line,
                      "tie": _canonical(payload).decode("utf-8"),
                      "kind": "excerpt", "payload": payload})

    seen_edges = set()
    if graph.get("edges") is not None and not isinstance(graph.get("edges"), list):
        omissions["graph-edges-invalid"] += 1
    graph_edges = graph.get("edges") if isinstance(graph.get("edges"), list) else []
    for edge in graph_edges:
        if not isinstance(edge, dict):
            omissions["edge-invalid"] += 1
            continue
        payload = {"kind": edge.get("kind"), "from_path": edge.get("from_path"),
                   "from_line": edge.get("from_line"), "to_path": edge.get("to_path"),
                   "to_line": edge.get("to_line"), "confidence": edge.get("confidence")}
        if (not isinstance(payload["kind"], str) or not payload["kind"]
                or not _valid_relpath(payload["from_path"]) or not _valid_relpath(payload["to_path"])
                or type(payload["from_line"]) is not int or payload["from_line"] < 1
                or type(payload["to_line"]) is not int or payload["to_line"] < 1
                or payload["confidence"] not in ("certain", "likely")):
            omissions["edge-invalid"] += 1
            continue
        if _forbidden(payload["from_path"]) or _forbidden(payload["to_path"]):
            omissions["edge-forbidden"] += 1
            continue
        key = _canonical(payload)
        if key in seen_edges:
            continue
        seen_edges.add(key)
        items.append({"rank": _edge_category(payload), "path": payload["from_path"],
                      "line": payload["from_line"], "tie": key.decode("utf-8"),
                      "kind": "edge", "payload": payload})

    items.sort(key=lambda item: (item["rank"], item["path"], item["line"], item["tie"]))
    anchors.sort(key=lambda anchor: (anchor["path"], anchor["old_start"], anchor["new_start"],
                                     anchor["old_count"], anchor["new_count"],
                                     _canonical(anchor).decode("utf-8")))

    def serialize(retained):
        packet = {
            "version": 1,
            "plan_id": plan["plan_id"],
            "snapshot_id": plan["snapshot_id"],
            "graph_status": graph.get("status") if isinstance(graph.get("status"), str) else "unavailable",
            "graph_version": graph_version,
            "inventory_sha256": inventory,
            "mode": mode,
            "signals": packet_signals,
            "anchors": anchors,
            "edges": [item["payload"] for item in retained if item["kind"] == "edge"],
            "excerpts": [item["payload"] for item in retained if item["kind"] == "excerpt"],
            "omissions": [{"count": omissions[reason], "reason": reason} for reason in sorted(omissions)],
            "graph_coverage": _graph_coverage(graph),
        }
        return _canonical(packet)

    retained = list(items)
    raw = serialize(retained)
    while len(raw) > limit:
        if not retained:
            raise ValueError("packet metadata exceeds limit")
        dropped = retained.pop()
        if dropped["kind"] == "excerpt":
            omissions[f"dropped:excerpt:{dropped['path']}"] += 1
        else:
            omissions[f"dropped:edge:{dropped['path']}"] += 1
        raw = serialize(retained)
    stats = {
        "bytes": len(raw),
        "estimated_tokens": (len(raw) + 3) // 4,
        "token_estimate": True,
        "anchors": len(anchors),
        "excerpts": sum(1 for item in retained if item["kind"] == "excerpt"),
        "edges": sum(1 for item in retained if item["kind"] == "edge"),
        "omissions": {reason: omissions[reason] for reason in sorted(omissions)},
        "dropped_excerpts": sum(count for reason, count in omissions.items()
                                if reason.startswith("dropped:excerpt:")),
        "dropped_edges": sum(count for reason, count in omissions.items()
                             if reason.startswith("dropped:edge:")),
        "graph_coverage": _graph_coverage(graph),
    }
    return raw, stats
