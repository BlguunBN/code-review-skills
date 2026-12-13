import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import sys
from random import Random

from v5_labels import classify
from v5_trial import ARMS, IDENTITY_FIELDS, _validate_identity


BOOTSTRAP_REPLICATES = 10_000
MIN_HOLDOUT_FAMILIES = 10
TARGETS = {
    "critical_recall": 0.85,
    "high_recall": 0.80,
    "precision": 0.85,
    "localization_among_true_positives": 0.90,
    "cross_file_recall": 0.70,
    "clean_false_block_rate": 0.05,
    "completion_rate": 0.95,
    "duplicate_share": 0.10,
}
ID_PATTERN = re.compile(r"[0-9a-f]{8,64}\Z")
INVENTORY_FIELDS = {"id", "family", "split", "truth"}
TRUTH_FIELDS = {"root", "category", "severity", "path", "line", "cross_file"}
LABEL_FIELDS = {"case_id", "arm", "decisions"}


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _canonical_hash(value: object) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


def _rate(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _validate_seed(seed: int) -> None:
    if type(seed) is not int or seed < 0:
        raise ValueError("seed must be a nonnegative integer")


def _validate_truth(value: object) -> dict | None:
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) not in (TRUTH_FIELDS, TRUTH_FIELDS - {"category"}):
        raise ValueError("invalid operator truth record")
    truth = {key: value[key] for key in ("root", "path", "line", "severity", "cross_file")}
    if (not isinstance(truth["root"], str) or not truth["root"].strip()
            or not isinstance(truth["path"], str) or not truth["path"].strip()
            or type(truth["line"]) is not int or truth["line"] < 1
            or truth["severity"] not in ("critical", "high", "medium", "low", "info")
            or type(truth["cross_file"]) is not bool):
        raise ValueError("invalid operator truth record")
    if "category" in value and (not isinstance(value["category"], str) or not value["category"].strip()):
        raise ValueError("invalid operator truth category")
    return truth


def _validate_inventory(value: object) -> tuple[list[dict], dict[str, dict]]:
    if not isinstance(value, list) or not value:
        raise ValueError("key inventory must be a nonempty list")
    by_id = {}
    for row in value:
        if not isinstance(row, dict) or row.keys() != INVENTORY_FIELDS:
            raise ValueError("invalid key inventory row")
        case_id, family, split = row["id"], row["family"], row["split"]
        if (not isinstance(case_id, str) or not ID_PATTERN.fullmatch(case_id) or case_id in by_id
                or not isinstance(family, str) or not family.strip()
                or split not in ("dev", "sealed", "pilot")):
            raise ValueError("invalid or repeated key inventory identity")
        truth = _validate_truth(row["truth"])
        by_id[case_id] = {
            **row,
            "truth_for_labels": truth,
        }
    if value != sorted(value, key=lambda row: row["id"]):
        raise ValueError("key inventory must be sorted by case ID")
    family_splits = {}
    for row in value:
        if family_splits.setdefault(row["family"], row["split"]) != row["split"]:
            raise ValueError("a family cannot span splits")
    return value, by_id


def _load_json(path: Path) -> object:
    def unique_pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON key in {path.name}")
            result[key] = value
        return result

    try:
        return json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=unique_pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError(f"invalid JSON number: {value}")),
        )
    except OSError as error:
        raise ValueError(f"cannot read {path.name}: {error}") from error
    except json.JSONDecodeError as error:
        raise ValueError(f"invalid JSON in {path.name}: {error}") from error


def _label_counts(row: dict) -> dict:
    fields = ("tp", "fp", "duplicates", "localized", "severity_recall", "cross_file_recall", "false_blocks")
    if any(field not in row for field in (*fields, "unresolved_labels", "comparison_published")):
        raise ValueError("metric row is missing adjudicated A4 counts")
    result = {field: row.get(field) for field in fields}
    result["unresolved_labels"] = row.get("unresolved_labels", 0)
    result["comparison_published"] = row.get("comparison_published", result["unresolved_labels"] == 0)
    if type(result["unresolved_labels"]) is not int or result["unresolved_labels"] < 0:
        raise ValueError("invalid unresolved label count")
    for field, value in result.items():
        if field in ("unresolved_labels", "comparison_published") or value is None:
            continue
        if type(value) is not int or value < 0:
            raise ValueError(f"invalid metric count: {field}")
    if type(result["comparison_published"]) is not bool:
        raise ValueError("invalid adjudication publication state")
    return result


def _quantile(values: list[float], probability: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if probability == 0.5:
        return statistics.median(ordered)
    return ordered[max(0, math.ceil(probability * len(ordered)) - 1)]


def summarize(rows: list[dict]) -> dict:
    if not isinstance(rows, list):
        raise ValueError("expected a list of metric rows")
    if not rows:
        return {
            "assigned": 0, "complete": 0, "completion_rate": None, "precision": None, "recall": None,
            "critical_recall": None, "high_recall": None, "localized_high_critical_recall": None,
            "severity_recall": None, "localization_among_true_positives": None, "cross_file_recall": None,
            "clean_false_block_rate": None, "duplicate_share": None,
            "wall_seconds": {"p50": None, "p95": None, "measured_rows": 0, "assigned_rows": 0},
            "tokens": {name: {"total": None, "measured_rows": 0, "assigned_rows": 0} for name in ("input", "output", "combined")},
            "cost_usd": {"total": None, "measured_rows": 0, "assigned_rows": 0},
            "targets_met": {**dict.fromkeys(TARGETS), "clean_false_block_rate": None},
            "denominators": {}, "unresolved_labels": 0, "quality_metrics_withheld": False,
        }
    if any(not isinstance(row, dict) for row in rows):
        raise ValueError("expected metric rows")
    arms = {row.get("arm") for row in rows}
    ids = [row.get("case_id") for row in rows]
    if len(arms) != 1:
        raise ValueError("summarize expects exactly one arm")
    if any(not isinstance(value, str) or not value for value in ids) or len(set(ids)) != len(ids):
        raise ValueError("summarize expects one row per assigned case")
    for row in rows:
        if ("truth" not in row or not isinstance(row.get("family"), str) or not row["family"].strip()
                or row.get("split") not in ("dev", "sealed", "pilot")):
            raise ValueError("metric row is missing its operator inventory assignment")
        if row.get("status") not in ("complete", "timeout", "error", "incomplete", "missing"):
            raise ValueError("invalid execution status")
        _validate_truth(row.get("truth"))

    labels = [_label_counts(row) for row in rows]
    unresolved = sum(label["unresolved_labels"] for label in labels)
    withheld = unresolved > 0 or any(label["comparison_published"] is not True for label in labels)
    complete = sum(row["status"] == "complete" for row in rows)
    positives = [row for row in rows if row.get("truth") is not None]
    critical = [row for row in positives if row["truth"]["severity"] == "critical"]
    high = [row for row in positives if row["truth"]["severity"] == "high"]
    high_critical = [row for row in positives if row["truth"]["severity"] in ("critical", "high")]
    cross_file = [row for row in positives if row["truth"]["cross_file"]]
    clean = [row for row in rows if row.get("truth") is None]
    clean_gate_rows = [label for row, label in zip(rows, labels) if row.get("truth") is None and label["false_blocks"] is not None]

    if withheld:
        tp = fp = duplicates = claim_count = precision = duplicate_share = None
        complete_tp = complete_severity = accepted_localized = None
    else:
        tp = sum(label["tp"] or 0 for label in labels)
        fp = sum(label["fp"] or 0 for label in labels)
        duplicates = sum(label["duplicates"] or 0 for label in labels)
        claim_count = tp + fp
        precision = _rate(tp, claim_count)
        duplicate_share = _rate(duplicates, claim_count + duplicates)
        complete_tp = sum(int(row["status"] == "complete" and (label["tp"] or 0) > 0) for row, label in zip(rows, labels))
        complete_severity = sum(int(row["status"] == "complete" and (label["tp"] or 0) > 0 and (label["severity_recall"] or 0) > 0) for row, label in zip(rows, labels))
        accepted_localized = sum(int((label["tp"] or 0) > 0 and (label["localized"] or 0) > 0) for label in labels)

    def localized_recall(stratum: list[dict], field: str) -> tuple[int | None, float | None]:
        if withheld:
            return None, None
        numerator = 0
        by_id = {row["case_id"]: (row, label) for row, label in zip(rows, labels)}
        for item in stratum:
            row, label = by_id[item["case_id"]]
            if row["status"] == "complete" and (label["tp"] or 0) > 0 and (label[field] or 0) > 0:
                numerator += 1
        return numerator, _rate(numerator, len(stratum))

    critical_num, critical_rate = localized_recall(critical, "tp")
    high_num, high_rate = localized_recall(high, "tp")
    localized_hc_num, localized_hc_rate = localized_recall(high_critical, "localized")
    cross_num, cross_rate = localized_recall(cross_file, "cross_file_recall")
    false_blocks = None if withheld else sum(label["false_blocks"] or 0 for label in clean_gate_rows)
    false_block_rate = None if withheld else _rate(false_blocks, len(clean_gate_rows))
    severity_rate = None if withheld else _rate(complete_severity, len(positives))
    localization_rate = None if withheld else _rate(accepted_localized, tp)

    wall_values = [
        row["wall_seconds"] for row in rows
        if type(row.get("wall_seconds")) in (int, float) and math.isfinite(row["wall_seconds"]) and row["wall_seconds"] >= 0
    ]
    tokens = {}
    for name in ("input", "output"):
        values = [row.get(f"{name}_tokens") for row in rows]
        known = [value for value in values if type(value) is int and value >= 0]
        tokens[name] = {"total": sum(known) if known else None, "measured_rows": len(known), "assigned_rows": len(rows)}
    combined = [
        row["input_tokens"] + row["output_tokens"] for row in rows
        if type(row.get("input_tokens")) is int and type(row.get("output_tokens")) is int
    ]
    tokens["combined"] = {"total": sum(combined) if combined else None, "measured_rows": len(combined), "assigned_rows": len(rows)}
    costs = [
        row["cost_usd"] for row in rows
        if type(row.get("cost_usd")) in (int, float) and math.isfinite(row["cost_usd"]) and row["cost_usd"] >= 0
    ]
    cost_total = sum(costs) if costs else None

    def target(value: float | None, threshold: float, *, lower: bool = False, observable: bool = True) -> bool | None:
        if value is None or not observable:
            return None
        return value <= threshold if lower else value >= threshold

    targets = {
        "critical_recall": target(critical_rate, TARGETS["critical_recall"]),
        "high_recall": target(high_rate, TARGETS["high_recall"]),
        "precision": target(precision, TARGETS["precision"]),
        "localization_among_true_positives": target(localization_rate, TARGETS["localization_among_true_positives"]),
        "cross_file_recall": target(cross_rate, TARGETS["cross_file_recall"]),
        "clean_false_block_rate": target(false_block_rate, TARGETS["clean_false_block_rate"], lower=True, observable=bool(clean) and len(clean_gate_rows) == len(clean)),
        "completion_rate": target(_rate(complete, len(rows)), TARGETS["completion_rate"]),
        "duplicate_share": target(duplicate_share, TARGETS["duplicate_share"], lower=True),
    }
    return {
        "assigned": len(rows),
        "complete": complete,
        "completion_rate": _rate(complete, len(rows)),
        "precision": precision,
        "recall": _rate(complete_tp or 0, len(positives)) if complete_tp is not None else None,
        "critical_recall": critical_rate,
        "high_recall": high_rate,
        "localized_high_critical_recall": localized_hc_rate,
        "severity_recall": severity_rate,
        "localization_among_true_positives": localization_rate,
        "cross_file_recall": cross_rate,
        "clean_false_block_rate": false_block_rate,
        "duplicate_share": duplicate_share,
        "wall_seconds": {"p50": _quantile(wall_values, 0.5), "p95": _quantile(wall_values, 0.95), "measured_rows": len(wall_values), "assigned_rows": len(rows)},
        "tokens": tokens,
        "cost_usd": {"total": cost_total, "measured_rows": len(costs), "assigned_rows": len(rows)},
        "targets_met": targets,
        "denominators": {
            "assigned_cases": len(rows), "positive_cases": len(positives), "critical_cases": len(critical),
            "high_cases": len(high), "high_critical_cases": len(high_critical), "cross_file_cases": len(cross_file),
            "severity_cases": len(positives),
            "clean_controls": len(clean), "clean_gate_outcomes": len(clean_gate_rows),
            "published_unique_claims": claim_count, "true_positives": tp, "false_positives": fp,
            "duplicates": duplicates, "localization_true_positives": tp,
        },
        "unresolved_labels": unresolved,
        "quality_metrics_withheld": withheld,
    }


def _binding(rows: list[dict]) -> tuple[bool, str | None, list[str]]:
    if not rows or any(not isinstance(row, dict) or row.get("_inventory_verified") is not True for row in rows):
        return False, "missing validated inventory binding", []
    inventories = [row.get("_inventory") for row in rows]
    digests = [row.get("_inventory_sha256") for row in rows]
    if any(not isinstance(value, list) for value in inventories) or any(value != inventories[0] for value in inventories):
        return False, "inconsistent inventory binding", []
    if any(value != digests[0] for value in digests) or not isinstance(digests[0], str):
        return False, "inconsistent inventory digest", []
    try:
        inventory, by_id = _validate_inventory(inventories[0])
    except ValueError:
        return False, "invalid bound inventory", []
    try:
        if _canonical_hash(inventory) != digests[0]:
            return False, "inventory digest mismatch", []
    except (TypeError, ValueError):
        return False, "invalid bound inventory encoding", []
    expected_ids = sorted(by_id)
    observed_ids = sorted({row.get("case_id") for row in rows if isinstance(row.get("case_id"), str)})
    if observed_ids != expected_ids:
        return False, "ledger case IDs do not match frozen inventory", []
    return True, None, expected_ids


def _identity(row: dict) -> dict | None:
    identity = row.get("identity")
    keys = ("provider", "model", "revision", "effort", "tool_access")
    if not isinstance(identity, dict) or any(key not in identity or identity[key] is None for key in keys):
        return None
    return {key: identity[key] for key in keys}


def _pair_is_comparable(plain: dict, other: dict) -> bool:
    return (
        plain.get("fixture") is False
        and other.get("fixture") is False
        and other.get("comparable") is True
        and isinstance(plain.get("candidate_sha256"), str)
        and plain.get("candidate_sha256") == other.get("candidate_sha256")
        and _identity(plain) is not None
        and _identity(plain) == _identity(other)
        and plain.get("identity") == plain.get("_frozen_identity")
        and other.get("identity") == other.get("_frozen_identity")
        and plain.get("prompt_sha256") == plain.get("_frozen_prompt_sha256")
        and other.get("prompt_sha256") == other.get("_frozen_prompt_sha256")
        and all(row.get("token_budget") == "within" and row.get("wall_budget") == "within" for row in (plain, other))
    )


def _frozen_arms(value: object) -> dict[str, dict]:
    if not isinstance(value, dict) or set(value) != set(ARMS):
        raise ValueError("trial manifest must freeze all review arms")
    result = {}
    for arm in ARMS:
        record = value[arm]
        if not isinstance(record, dict) or record.keys() != set(IDENTITY_FIELDS) | {"prompt_sha256"}:
            raise ValueError("invalid frozen arm identity")
        prompt_digest = record["prompt_sha256"]
        if not isinstance(prompt_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", prompt_digest):
            raise ValueError("invalid frozen arm prompt digest")
        identity = {key: record[key] for key in IDENTITY_FIELDS}
        try:
            _validate_identity(identity)
        except ValueError as error:
            raise ValueError("invalid frozen arm identity") from error
        result[arm] = {"identity": identity, "prompt_sha256": prompt_digest}
    return result


def _family_effect(sampled: list[str], family_cases: dict[str, list[dict]], arm: str) -> float | None:
    numerator = {arm: 0, "plain": 0}
    denominator = 0
    for family in sampled:
        for case in family_cases[family]:
            truth = case["truth"]
            if truth is None or truth["severity"] not in ("critical", "high"):
                continue
            denominator += 1
            for selected_arm in ("plain", arm):
                row = case["arms"][selected_arm]
                if (row["status"] == "complete" and (row.get("tp") or 0) > 0
                        and (row.get("localized") or 0) > 0):
                    numerator[selected_arm] += 1
    if denominator == 0:
        return None
    return numerator[arm] / denominator - numerator["plain"] / denominator


def paired(rows: list[dict], arm: str, seed: int) -> dict:
    _validate_seed(seed)
    if arm not in ("context", "full"):
        raise ValueError("arm must be context or full")
    result = {
        "arm": arm,
        "baseline": "plain",
        "seed": seed,
        "bootstrap_replicates": BOOTSTRAP_REPLICATES,
        "effect": None,
        "confidence_interval": None,
        "precision_difference": None,
        "precision_regression": None,
        "claim_allowed": False,
        "reasons": [],
    }
    if not isinstance(rows, list) or not rows:
        result["reasons"].append("no rows")
        return result
    bound, reason, expected_ids = _binding(rows)
    if not bound:
        result["reasons"].append(reason or "invalid inventory binding")
        return result

    assigned = {}
    invalid = False
    for row in rows:
        if row.get("arm") not in ARMS or not isinstance(row.get("case_id"), str):
            invalid = True
            continue
        job = (row["case_id"], row["arm"])
        if job in assigned:
            invalid = True
        assigned[job] = row
    expected = {(case_id, selected_arm) for case_id in expected_ids for selected_arm in ARMS}
    if invalid or set(assigned) != expected:
        result["reasons"].append("incomplete or duplicate case-by-arm matrix")
        return result

    by_case = {}
    for case_id in expected_ids:
        case_rows = [assigned[(case_id, selected_arm)] for selected_arm in ARMS]
        truths = [row.get("truth") for row in case_rows]
        families = {row.get("family") for row in case_rows}
        splits = {row.get("split") for row in case_rows}
        if len(families) != 1 or len(splits) != 1 or any(value != truths[0] for value in truths):
            result["reasons"].append("inconsistent joined case metadata")
            return result
        by_case[case_id] = {
            "truth": truths[0],
            "family": case_rows[0].get("family"),
            "split": case_rows[0].get("split"),
            "arms": {row["arm"]: row for row in case_rows},
        }

    inventory = rows[0]["_inventory"]
    for item in inventory:
        case = by_case[item["id"]]
        if (case["family"] != item["family"] or case["split"] != item["split"]
                or case["truth"] != item["truth"]):
            result["reasons"].append("joined rows differ from frozen inventory")
            return result

    sealed_ids = [case_id for case_id in expected_ids if by_case[case_id]["split"] == "sealed"]
    sealed_families = sorted({by_case[case_id]["family"] for case_id in sealed_ids})
    if len(sealed_families) < MIN_HOLDOUT_FAMILIES:
        result["reasons"].append("fewer than ten sealed holdout families")
    if any(row.get("unresolved_labels", 0) or row.get("comparison_published") is not True for row in rows):
        result["reasons"].append("unresolved adjudication labels")
    if any(not _pair_is_comparable(by_case[case_id]["arms"]["plain"], by_case[case_id]["arms"][arm]) for case_id in expected_ids):
        result["reasons"].append("incomparable assigned case pairs")

    sealed_truth = [by_case[case_id]["truth"] for case_id in sealed_ids]
    required_strata = (
        ("critical", lambda value: value is not None and value["severity"] == "critical"),
        ("high", lambda value: value is not None and value["severity"] == "high"),
        ("cross-file", lambda value: value is not None and value["cross_file"]),
        ("clean", lambda value: value is None),
    )
    for name, predicate in required_strata:
        if not any(predicate(value) for value in sealed_truth):
            result["reasons"].append(f"missing {name} holdout stratum")
    if result["reasons"]:
        return result

    treatment_rows = [assigned[(case_id, arm)] for case_id in sealed_ids]
    baseline_rows = [assigned[(case_id, "plain")] for case_id in sealed_ids]
    treatment = summarize(treatment_rows)
    baseline = summarize(baseline_rows)
    result["arm_summary"] = treatment
    result["plain_summary"] = baseline
    treatment_precision = treatment["precision"]
    baseline_precision = baseline["precision"]
    precision_difference = (
        treatment_precision - baseline_precision
        if treatment_precision is not None and baseline_precision is not None else None
    )
    result["precision_difference"] = precision_difference
    result["precision_regression"] = precision_difference is None or precision_difference < 0
    result["effect"] = treatment["localized_high_critical_recall"] - baseline["localized_high_critical_recall"]

    family_cases = {}
    for case_id in sealed_ids:
        case = by_case[case_id]
        family_cases.setdefault(case["family"], []).append(case)
    rng = Random(seed)
    effects = []
    for _ in range(BOOTSTRAP_REPLICATES):
        sampled = [rng.choice(sealed_families) for _ in sealed_families]
        value = _family_effect(sampled, family_cases, arm)
        if value is None or not math.isfinite(value):
            result["reasons"].append("undefined bootstrap replicate")
            return result
        effects.append(value)
    effects.sort()
    result["confidence_interval"] = {
        "level": 0.95,
        "method": "family-clustered percentile bootstrap",
        "lower": effects[249],
        "upper": effects[9749],
    }
    if result["effect"] <= 0:
        result["reasons"].append("observed localized high/critical recall effect is not positive")
    if effects[249] <= 0:
        result["reasons"].append("95% interval does not clear zero")
    if result["precision_regression"]:
        result["reasons"].append("precision regressed or is undefined")
    result["claim_allowed"] = not result["reasons"]
    return result


def score_trial(trial_dir: Path, arm: str, seed: int) -> dict:
    _validate_seed(seed)
    if arm not in ("context", "full"):
        raise ValueError("arm must be context or full")
    directory = Path(trial_dir)
    trial = _load_json(directory / "trial.json")
    key = _load_json(directory / "key.json")
    ledger = _load_json(directory / "ledger.json")
    labels = _load_json(directory / "labels.json")
    if not isinstance(trial, dict) or trial.get("schema_version") != 1:
        raise ValueError("invalid frozen trial manifest")
    frozen_arms = _frozen_arms(trial.get("arms"))
    if not isinstance(key, dict) or set(key) != {"schema_version", "inventory"} or key["schema_version"] != 1:
        raise ValueError("invalid operator key envelope")
    inventory, by_id = _validate_inventory(key["inventory"])
    digest = _canonical_hash(inventory)
    if trial.get("source_inventory_sha256") != digest:
        raise ValueError("key inventory digest does not match frozen trial")
    if not isinstance(ledger, list) or not isinstance(labels, list):
        raise ValueError("ledger and labels must be lists")

    expected_jobs = {(case_id, selected_arm) for case_id in by_id for selected_arm in ARMS}
    ledger_by_job = {}
    for row in ledger:
        if not isinstance(row, dict):
            raise ValueError("invalid ledger row")
        case_id, selected_arm = row.get("case_id"), row.get("arm")
        if not isinstance(case_id, str) or selected_arm not in ARMS:
            raise ValueError("invalid ledger assignment identity")
        job = case_id, selected_arm
        if job not in expected_jobs or job in ledger_by_job:
            raise ValueError("ledger has an unknown or repeated case-arm row")
        if row.get("status") not in ("complete", "missing", "timeout", "error", "incomplete"):
            raise ValueError("invalid ledger execution status")
        ledger_by_job[job] = row
    if set(ledger_by_job) != expected_jobs:
        raise ValueError("ledger does not cover every frozen case-arm assignment")

    labels_by_job = {}
    for record in labels:
        if not isinstance(record, dict) or record.keys() != LABEL_FIELDS:
            raise ValueError("invalid label row")
        case_id, selected_arm = record["case_id"], record["arm"]
        if not isinstance(case_id, str) or selected_arm not in ARMS:
            raise ValueError("invalid label assignment identity")
        job = case_id, selected_arm
        if job not in expected_jobs or job in labels_by_job:
            raise ValueError("labels have an unknown or repeated case-arm row")
        if not isinstance(record["decisions"], list):
            raise ValueError("label decisions must be a list")
        labels_by_job[job] = record["decisions"]
    if set(labels_by_job) != expected_jobs:
        raise ValueError("labels do not cover every frozen case-arm assignment")

    rows = []
    for case_id in sorted(by_id):
        case = by_id[case_id]
        for selected_arm in ARMS:
            job = case_id, selected_arm
            counts = classify(case["truth_for_labels"], labels_by_job[job])
            frozen = frozen_arms[selected_arm]
            source = ledger_by_job[job]
            rows.append({
                **source,
                "family": case["family"],
                "split": case["split"],
                "truth": case["truth"],
                **counts,
                "_frozen_identity": frozen["identity"],
                "_frozen_prompt_sha256": frozen["prompt_sha256"],
                "_inventory": inventory,
                "_inventory_sha256": digest,
                "_inventory_verified": True,
            })
    frozen_identity_mismatch = any(row.get("identity") != row.get("_frozen_identity") for row in rows)
    prompt_receipt_mismatch = any(row.get("prompt_sha256") != row.get("_frozen_prompt_sha256") for row in rows)
    if any(case["split"] == "pilot" for case in by_id.values()):
        raise ValueError("pilot fixtures are non-scoreable")
    summaries = {
        selected_arm: summarize([row for row in rows if row["arm"] == selected_arm and row["split"] == "sealed"])
        for selected_arm in ARMS
    }
    development_summaries = {
        selected_arm: summarize([row for row in rows if row["arm"] == selected_arm and row["split"] == "dev"])
        for selected_arm in ARMS
    }
    contrasts = {
        selected_arm: paired(rows, selected_arm, seed)
        for selected_arm in ("context", "full")
    }
    for contrast in contrasts.values():
        if frozen_identity_mismatch:
            contrast["reasons"].append("ledger identity does not match frozen trial")
            contrast["claim_allowed"] = False
        if prompt_receipt_mismatch:
            contrast["reasons"].append("prompt receipt does not match frozen trial")
            contrast["claim_allowed"] = False
    return {
        "schema_version": 1,
        "trial_seed": trial.get("seed"),
        "source_inventory_sha256": digest,
        "requested_arm": arm,
        "summaries": summaries,
        "development_summaries": development_summaries,
        "contrasts": contrasts,
        "design_targets": TARGETS,
        "sealed_claims_only": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Summarize a frozen local ReviewGate V5 trial")
    parser.add_argument("trial_dir", type=Path)
    parser.add_argument("--arm", choices=("context", "full"), required=True)
    parser.add_argument("--seed", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        summary = score_trial(args.trial_dir, args.arm, args.seed)
        output = args.trial_dir / "summary.json"
        with output.open("xb") as target:
            target.write(_canonical_bytes(summary) + b"\n")
        print(json.dumps(summary, sort_keys=True, indent=2, allow_nan=False))
        return 0
    except (OSError, ValueError) as error:
        print(f"v5 metrics: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
