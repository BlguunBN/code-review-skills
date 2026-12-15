#!/usr/bin/env python3
"""Independent challenge adjudication and invariant evidence levels (V5 D3).

``decide(finding, challenge, requirement)`` classifies a fresh independent
challenge of a material finding as ``supported``, ``disputed``, or
``unresolved``. Identity is strict: the same session, a matching
fingerprint/snapshot, a distinct canonical model when required, citations
that resolve, and no unresolved uncertainties are all mandatory — any
failure yields ``unresolved`` and the function never raises and never
mutates its inputs.

``invariant_level(record, receipts)`` grades an invariant record as
``none`` (no usable path), ``file`` (path only), ``invariant`` (all
boundary fields validated), or ``dynamic`` (a named negative test backed
by a matching successful receipt — prose claims never earn ``dynamic``).

Stdlib only. Requires Python 3.11+.
"""

import re

_AUTHORIZATION_DECISIONS = frozenset({
    "allowed", "allow", "approved", "denied", "deny", "rejected",
})
_PASSED_STATUSES = frozenset({"passed"})


def _text(value):
    return value.strip() if isinstance(value, str) and value.strip() else None


def _canonical_model(model, requirement):
    raw = _text(model)
    if raw is None:
        return None
    mapping = requirement.get("canonical_models") if isinstance(requirement, dict) else None
    if mapping is not None and not isinstance(mapping, dict):
        return None
    if isinstance(mapping, dict):
        normalized = {k.strip().lower(): v for k, v in mapping.items() if isinstance(k, str)}
        for key in (raw, raw.strip().lower()):
            if key in normalized:
                return _text(normalized[key])
    return raw.strip()


def _occurrences_conflict(finding, challenge):
    raw = challenge.get("occurrences")
    if raw is None:
        return False
    if not isinstance(raw, list):
        return True
    known = set()
    known_keys = set()
    finding_fp = _text(finding.get("fingerprint"))
    for occ in finding.get("occurrences") or []:
        if isinstance(occ, dict):
            for key in ("id", "fingerprint", "native_id"):
                if _text(occ.get(key)):
                    known.add(_text(occ.get(key)))
            if "line" in occ:
                known_keys.add((occ.get("line"), occ.get("source") or "", occ.get("native_id") or ""))
    for occ in raw:
        if isinstance(occ, dict):
            matched = False
            for key in ("fingerprint", "id", "occurrence_id"):
                value = _text(occ.get(key))
                if value and (value in known or value == finding_fp):
                    matched = True
            if not matched and (occ.get("line"), occ.get("source") or "", occ.get("native_id") or "") in known_keys:
                matched = True
            if not matched:
                return True
        elif isinstance(occ, str):
            value = _text(occ)
            if not value or (value not in known and value != finding_fp):
                return True
        else:
            return True
    return False


def decide(finding, challenge, requirement) -> str:
    """Classify ``challenge`` of ``finding``; never raises, never mutates."""
    try:
        return _decide(finding, challenge, requirement)
    except Exception:  # noqa: BLE001 - adjudication fails closed to unresolved
        return "unresolved"


def _decide(finding, challenge, requirement) -> str:
    if not isinstance(finding, dict) or not isinstance(challenge, dict):
        return "unresolved"
    if not isinstance(requirement, dict):
        return "unresolved"
    fingerprint = _text(finding.get("fingerprint"))
    if fingerprint is None or _text(challenge.get("fingerprint")) != fingerprint:
        return "unresolved"
    finding_snap = _text(finding.get("snapshot_id"))
    challenge_snap = _text(challenge.get("snapshot_id"))
    pinned_snap = _text(requirement.get("snapshot_id"))
    if pinned_snap is not None:
        if finding_snap != pinned_snap or challenge_snap != pinned_snap:
            return "unresolved"
    elif finding_snap is None or challenge_snap is None or finding_snap != challenge_snap:
        return "unresolved"
    finding_session = _text(finding.get("session_id"))
    challenge_session = _text(challenge.get("session_id"))
    if finding_session is None or challenge_session is None or finding_session == challenge_session:
        return "unresolved"
    finding_reviewer = _text(finding.get("reviewer"))
    challenge_reviewer = _text(challenge.get("reviewer"))
    if finding_reviewer is not None and challenge_reviewer is not None and finding_reviewer == challenge_reviewer:
        return "unresolved"
    if "distinct_model" in requirement and type(requirement["distinct_model"]) is not bool:
        return "unresolved"
    if requirement.get("distinct_model") is True:
        finding_model = _canonical_model(finding.get("model"), requirement)
        challenge_model = _canonical_model(challenge.get("model"), requirement)
        if finding_model is None or challenge_model is None or finding_model == challenge_model:
            return "unresolved"
        families = requirement.get("model_families")
        if isinstance(families, dict):
            normalized = {str(key).strip().lower(): value for key, value in families.items()
                          if isinstance(key, str) and isinstance(value, str)}
            first = normalized.get(finding_model.strip().lower())
            second = normalized.get(challenge_model.strip().lower())
            if first and second and first.strip().lower() == second.strip().lower():
                return "unresolved"
    decision = challenge.get("decision") or challenge.get("verdict") or challenge.get("outcome")
    if decision not in ("supported", "disputed"):
        return "unresolved"
    uncertainties = challenge.get("unresolved_uncertainties")
    if uncertainties is not None:
        if not isinstance(uncertainties, list) or uncertainties:
            return "unresolved"
    citations = challenge.get("citations")
    if not isinstance(citations, list) or not citations:
        return "unresolved"
    finding_path = _text(finding.get("path"))
    if finding_path is None:
        return "unresolved"
    finding_line = finding.get("line")
    for citation in citations:
        if isinstance(citation, str):
            text = _text(citation)
            if text is None or not (text == finding_path or text.startswith(finding_path + ":")):
                return "unresolved"
        elif isinstance(citation, dict):
            cpath = _text(citation.get("path")) or _text(citation.get("file"))
            if cpath != finding_path:
                return "unresolved"
            if "line" in citation and (type(citation.get("line")) is not int
                                        or type(finding_line) is not int
                                        or citation.get("line") != finding_line):
                return "unresolved"
        else:
            return "unresolved"
    challenge_line = challenge.get("line")
    if "line" in challenge and (type(finding_line) is not int or type(challenge_line) is not int
                                 or finding_line != challenge_line):
        return "unresolved"
    if _occurrences_conflict(finding, challenge):
        return "unresolved"
    if requirement.get("require_source_investigation") is True:
        if not _independent_source_investigation(challenge, finding):
            return "unresolved"
    return decision


def _valid_investigation_path(path):
    if (not isinstance(path, str) or not path or "\0" in path or "\\" in path
            or path.startswith("/") or re.match(r"^[A-Za-z]:", path)):
        return False
    parts = path.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _parse_investigation_location(entry):
    path = line = None
    if isinstance(entry, str):
        raw = entry.strip()
        if ":" not in raw:
            return None, None
        head, _, tail = raw.rpartition(":")
        if not re.fullmatch(r"[1-9][0-9]*", tail):
            return None, None
        path, line = head, int(tail)
    elif isinstance(entry, dict):
        path = _text(entry.get("path")) or _text(entry.get("file"))
        raw_line = entry.get("line")
        if raw_line is not None:
            if type(raw_line) is not int or raw_line < 1:
                return None, None
            line = raw_line
        lines = entry.get("lines")
        if lines is not None:
            if (not isinstance(lines, list) or not lines
                    or any(type(value) is not int or value < 1 for value in lines)):
                return None, None
            if line is None:
                line = lines[0]
        if line is None:
            return None, None
    else:
        return None, None
    if not _valid_investigation_path(path):
        return None, None
    return path, line


def _independent_source_investigation(challenge, finding):
    entries = challenge.get("source_investigation")
    if not isinstance(entries, list) or not entries:
        return False
    finding_path = _text(finding.get("path"))
    finding_line = finding.get("line")
    distinct = False
    for entry in entries:
        path, line = _parse_investigation_location(entry)
        if path is None:
            return False
        if path != finding_path or line != finding_line:
            distinct = True
    return distinct


def _list_names(value):
    """Return citation names for a str/dict list, or None when malformed."""
    if not isinstance(value, list):
        return None
    names = []
    for item in value:
        if isinstance(item, str) and item.strip():
            names.append(item.strip())
        elif isinstance(item, dict):
            name = _text(item.get("path")) or _text(item.get("file")) or _text(item.get("name")) or _text(item.get("id")) or _text(item.get("assertion"))
            if name is None:
                return None
            names.append(name.strip())
        else:
            return None
    return names


def _receipt_matches(receipt, assertion, record):
    if not isinstance(receipt, dict):
        return False
    status = _text(receipt.get("status"))
    if status is None or status.strip().lower() not in _PASSED_STATUSES:
        return False
    named = _text(receipt.get("assertion")) or _text(receipt.get("name")) or _text(receipt.get("id"))
    if named is not None and named != assertion:
        return False
    fingerprint = _text(receipt.get("fingerprint"))
    record_fingerprint = _text(record.get("fingerprint"))
    if fingerprint is None or record_fingerprint is None or fingerprint != record_fingerprint:
        return False
    snapshot = _text(receipt.get("snapshot_id"))
    record_snapshot = _text(record.get("snapshot_id"))
    if snapshot is None or record_snapshot is None or snapshot != record_snapshot:
        return False
    return True


def _dynamic_evidence(record, negative_names, receipts):
    if not negative_names:
        return False
    if isinstance(receipts, dict):
        for name in negative_names:
            receipt = receipts.get(name)
            if receipt is not None and _receipt_matches(receipt, name, record):
                return True
        return False
    if isinstance(receipts, list):
        for name in negative_names:
            for candidate in receipts:
                if not isinstance(candidate, dict):
                    continue
                named = _text(candidate.get("assertion")) or _text(candidate.get("name")) or _text(candidate.get("id"))
                if named == name and _receipt_matches(candidate, name, record):
                    return True
    return False


def invariant_level(record: dict, receipts: dict) -> str:
    """Grade ``record`` as none/file/invariant/dynamic; never raises."""
    try:
        return _invariant_level(record, receipts)
    except Exception:  # noqa: BLE001 - grading fails closed to file/none path below
        return "file" if isinstance(record, dict) and _text(record.get("path")) else "none"


def _invariant_level(record, receipts) -> str:
    if not isinstance(record, dict):
        return "none"
    path = _text(record.get("path"))
    if path is None:
        return "none"
    for field in ("boundary", "entrypoint", "invariant", "authorization_decision"):
        if _text(record.get(field)) is None:
            return "file"
    if record["authorization_decision"].strip().lower() not in _AUTHORIZATION_DECISIONS:
        return "file"
    uncertainties = record.get("unresolved_uncertainties")
    if uncertainties is not None:
        if not isinstance(uncertainties, list):
            return "file"
        if uncertainties:
            return "file"
    affected = _list_names(record.get("affected_callers"))
    data_paths = _list_names(record.get("data_access_paths"))
    negative = _list_names(record.get("negative_tests"))
    if affected is None or data_paths is None or negative is None:
        return "file"
    citations = record.get("citations")
    if citations is not None:
        resolved = {path, *affected, *data_paths, *negative}
        names = _list_names(citations)
        if names is None or any(name not in resolved for name in names):
            return "file"
    if _dynamic_evidence(record, negative, receipts):
        return "dynamic"
    return "invariant"
