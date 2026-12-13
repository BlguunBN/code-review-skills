from collections import defaultdict
import re
from unicodedata import category


CLAIM_FIELDS = {"root", "path", "line", "severity", "cross_file"}
SEVERITIES = ("critical", "high", "medium", "low", "info")
METRICS = (
    "tp", "fp", "duplicates", "localized", "distinct_root_precision",
    "severity_recall", "cross_file_recall", "false_blocks",
)


def _nonblank(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _path(value: object) -> bool:
    return (
        isinstance(value, str)
        and not any(char in value for char in "\\\x00:")
        and all(part.strip() and part not in (".", "..") for part in value.split("/"))
    )


def _validate_claims(claims: dict, *, nullable: bool) -> None:
    if not isinstance(claims, dict) or claims.keys() != CLAIM_FIELDS:
        raise ValueError("invalid claim fields")
    validators = {
        "root": _nonblank,
        "path": _path,
        "line": lambda value: type(value) is int and value > 0,
        "severity": lambda value: value in SEVERITIES,
        "cross_file": lambda value: type(value) is bool,
    }
    for field, check in validators.items():
        value = claims[field]
        if nullable and value is None:
            continue
        if not check(value):
            raise ValueError(f"invalid claim field: {field}")


def _finding(record: dict) -> tuple[str, dict, str | None, bool | None]:
    occurrence = record.get("id")
    if (record.keys() != {"kind", "id", "reviewer", "operator_label"}
            or not isinstance(occurrence, str) or not re.fullmatch(r"[0-9a-f]{8,64}", occurrence)):
        raise ValueError("invalid finding fields or occurrence ID")
    reviewer = record["reviewer"]
    if (not isinstance(reviewer, dict) or reviewer.keys() != {"text", "claims"}
            or not isinstance(reviewer["text"], str)):
        raise ValueError("invalid reviewer record")
    _validate_claims(reviewer["claims"], nullable=True)

    label = record["operator_label"]
    if (not isinstance(label, dict) or label.keys() != {"disputed", "judgments"}
            or type(label["disputed"]) is not bool or not isinstance(label["judgments"], list)
            or len(label["judgments"]) != (2 if label["disputed"] else 1)):
        raise ValueError("invalid operator label")
    operators = set()
    votes = []
    for judgment in label["judgments"]:
        if not isinstance(judgment, dict) or judgment.keys() != {"operator_id", "root", "acceptance"}:
            raise ValueError("invalid operator judgment fields")
        operator, root, acceptance = judgment["operator_id"], judgment["root"], judgment["acceptance"]
        if (not _nonblank(operator) or operator != operator.strip()
                or any(category(char) in ("Cc", "Cf") for char in operator)
                or operator in operators
                or (root is not None and not _nonblank(root))
                or (acceptance is not None and type(acceptance) is not bool)):
            raise ValueError("invalid or repeated operator judgment")
        operators.add(operator)
        votes.append((root, acceptance))
    root, acceptance = votes[0] if len(set(votes)) == 1 else (None, None)
    return occurrence, reviewer["claims"], root, acceptance


def classify(truth: dict | None, decisions: list[dict]) -> dict:
    """Score one case using operator judgments and an optional observed gate outcome."""
    if truth is not None:
        _validate_claims(truth, nullable=False)
    if not isinstance(decisions, list):
        raise ValueError("expected a decision list")

    occurrences = set()
    unresolved = []
    groups = defaultdict(list)
    rootless = 0
    gate = None
    for record in decisions:
        if not isinstance(record, dict):
            raise ValueError("invalid decision")
        kind = record.get("kind")
        if kind == "gate":
            if (gate is not None or record.keys() != {"kind", "outcome"}
                    or record["outcome"] not in ("blocked", "passed")):
                raise ValueError("invalid or repeated gate outcome")
            gate = record["outcome"]
            continue
        if kind != "finding":
            raise ValueError("unknown decision kind")
        occurrence, claims, root, acceptance = _finding(record)
        if occurrence in occurrences:
            raise ValueError("repeated occurrence ID")
        occurrences.add(occurrence)
        if acceptance is None:
            unresolved.append(occurrence)
        elif acceptance and root is None:
            rootless += 1
        elif acceptance:
            groups[root].append(claims)

    result = {
        "unresolved_labels": len(unresolved),
        "unresolved_occurrences": sorted(unresolved),
        "comparison_published": not unresolved,
    }
    if unresolved:
        return {**result, **dict.fromkeys(METRICS)}

    matches = groups.get(truth["root"], []) if truth is not None else []
    tp = int(bool(matches))
    distinct = len(groups) + rootless
    localized = 0
    severity_recall = cross_file_recall = None
    if truth is not None:
        localized = int(any(
            claim["path"] == truth["path"] and claim["line"] == truth["line"] for claim in matches
        ))
        severity_recall = int(any(claim["severity"] == truth["severity"] for claim in matches))
        if truth["cross_file"]:
            cross_file_recall = int(any(claim["cross_file"] for claim in matches))
    return {
        **result,
        "tp": tp,
        "fp": distinct - tp,
        "duplicates": sum(len(claims) - 1 for claims in groups.values()),
        "localized": localized,
        "distinct_root_precision": tp / distinct if distinct else None,
        "severity_recall": severity_recall,
        "cross_file_recall": cross_file_recall,
        "false_blocks": int(gate == "blocked") if truth is None and gate is not None else None,
    }
