from collections import defaultdict
import json
from math import isfinite
from pathlib import Path
from random import Random
import re


ARMS = ("plain", "context", "full")
TOKEN_LIMIT = 120_000
WALL_LIMIT = 600
STATUSES = ("complete", "timeout", "error", "incomplete")
ATTEMPT_KINDS = ("initial", "retry", "challenge")
MEASURES = ("input_tokens", "output_tokens", "cost_usd", "wall_seconds")
IDENTITY_FIELDS = ("provider", "model", "revision", "effort", "tool_access")
RESULT_FIELDS = {"case_id", "arm", "status", "candidate_sha256", "attempts", "identity", "prompt_sha256", "response"}
FIXTURE_FIELDS = {*MEASURES, "fixture", "comparable"}


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _digest(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _validate_seed(seed: int) -> None:
    if type(seed) is not int or seed < 0:
        raise ValueError("seed must be a nonnegative integer")


def assign(ids: list[str], seed: int) -> list[tuple[str, str]]:
    _validate_seed(seed)
    if not isinstance(ids, list) or not ids or not all(map(_text, ids)) or len(set(ids)) != len(ids):
        raise ValueError("assignment requires unique nonblank case IDs")
    shuffled = sorted(ids)
    Random(seed).shuffle(shuffled)
    jobs = []
    for index, case_id in enumerate(shuffled):
        start = index % len(ARMS)
        jobs.extend((case_id, arm) for arm in ARMS[start:] + ARMS[:start])
    return jobs


def _validate_jobs(jobs: list[tuple[str, str]]) -> set[tuple[str, str]]:
    if not isinstance(jobs, list) or not jobs:
        raise ValueError("expected a nonempty job list")
    result = set()
    for job in jobs:
        if (not isinstance(job, tuple) or len(job) != 2
                or not _text(job[0]) or job[1] not in ARMS or job in result):
            raise ValueError("expected unique case and arm assignments")
        result.add(job)
    if len(result) != len(ARMS) * len({case_id for case_id, _ in result}):
        raise ValueError("each case must be assigned all review arms")
    return result


def _validate_identity(identity: dict) -> None:
    if not isinstance(identity, dict) or set(identity) != set(IDENTITY_FIELDS):
        raise ValueError("invalid review identity fields")
    if any(identity[field] is not None and not _text(identity[field]) for field in IDENTITY_FIELDS[:-1]):
        raise ValueError("review identity fields must be strings or null")
    tools = identity["tool_access"]
    if tools is not None and (
        not isinstance(tools, list) or not all(map(_text, tools)) or sorted(set(tools)) != tools
    ):
        raise ValueError("tool access must be null or sorted unique names")


def _identity_match(left: dict | None, right: dict | None) -> bool:
    return left is not None and right == left and all(left[field] is not None for field in IDENTITY_FIELDS)


def write_trial(path: Path, *, seed: int, arms: dict, source_inventory_sha256: str) -> None:
    """Freeze operator metadata at an explicit path in an existing private directory."""
    _validate_seed(seed)
    if not _digest(source_inventory_sha256) or not isinstance(arms, dict) or set(arms) != set(ARMS):
        raise ValueError("trial requires all three arms and a source inventory digest")
    identities = {}
    for arm in ARMS:
        entry = arms[arm]
        if not isinstance(entry, dict) or not _digest(entry.get("prompt_sha256")):
            raise ValueError("trial arm requires a prompt digest")
        identity = {key: value for key, value in entry.items() if key != "prompt_sha256"}
        _validate_identity(identity)
        identities[arm] = identity
    models = [tuple(identity[key] for key in IDENTITY_FIELDS[:3]) for identity in identities.values()]
    known = {model for model in models if None not in model}
    if len(known) > 1:
        layout = "heterogeneous"
    elif all(None not in model for model in models):
        layout = "homogeneous"
    else:
        layout = "unknown"
    trial = {
        "schema_version": 1,
        "seed": seed,
        "assignment": "random-shuffle-rotate-v1",
        "source_inventory_sha256": source_inventory_sha256,
        "arms": arms,
        "ceilings": {"tokens_per_arm": TOKEN_LIMIT, "wall_seconds_per_case_arm": WALL_LIMIT},
        "model_layout": layout,
        "primary_model_match": _identity_match(identities["plain"], identities["full"]),
    }
    payload = json.dumps(trial, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    with path.open("xb") as target:
        target.write(payload + b"\n")


def _valid_measure(field: str, value: object) -> bool:
    if value is None:
        return True
    if type(value) is int:
        return value >= 0
    return not field.endswith("_tokens") and type(value) is float and isfinite(value) and value >= 0


def _sum_measures(values: list) -> tuple[int | float, int | float | None]:
    try:
        subtotal = sum(value for value in values if value is not None)
    except OverflowError as error:
        raise ValueError("invalid aggregate measurement") from error
    if isinstance(subtotal, float) and not isfinite(subtotal):
        raise ValueError("invalid aggregate measurement")
    return subtotal, None if None in values else subtotal


def _budget(subtotal: int | float, total: int | float | None, ceiling: int) -> str:
    if subtotal > ceiling:
        return "over"
    return "unknown" if total is None else "within"


def _empty_row(job: tuple[str, str], *, fixture: bool) -> dict:
    return {
        "case_id": job[0],
        "arm": job[1],
        "status": "complete" if fixture else "missing",
        "candidate_sha256": None,
        "identity": None,
        "response": "" if fixture else None,
        "attempts": [],
        **dict.fromkeys(MEASURES, 0 if fixture else None),
        "fixture": fixture,
        "comparable": False,
    }


def fixture_results(jobs: list[tuple[str, str]]) -> list[dict]:
    _validate_jobs(jobs)
    return [_empty_row(job, fixture=True) for job in jobs]


def _result_row(job: tuple[str, str], result: dict) -> tuple[dict, int]:
    if result.get("fixture") is True:
        expected = _empty_row(job, fixture=True)
        if result != expected or any(type(result[field]) is not int for field in MEASURES):
            raise ValueError("invalid offline fixture result")
        return expected, 0

    if (set(result) - RESULT_FIELDS - {"fixture"} or result.get("fixture", False) is not False
            or result.get("status") not in STATUSES):
        raise ValueError("invalid result fields or status")
    prompt_digest = result.get("prompt_sha256")
    if not _digest(prompt_digest):
        raise ValueError("measured result requires a valid prompt digest receipt")
    candidate = result.get("candidate_sha256")
    if candidate is not None and not _digest(candidate):
        raise ValueError("invalid candidate digest")
    identity = result.get("identity")
    if identity is not None:
        _validate_identity(identity)
    response = result.get("response")
    if response is not None and not isinstance(response, str):
        raise ValueError("expected response text or null")
    attempts = result.get("attempts")
    if not isinstance(attempts, list) or not attempts:
        raise ValueError("result requires an attempt record")
    final_review_status = None
    for index, attempt in enumerate(attempts):
        if (not isinstance(attempt, dict) or set(attempt) != {"kind", "status", *MEASURES}
                or attempt["kind"] not in ATTEMPT_KINDS or attempt["status"] not in STATUSES
                or not all(_valid_measure(field, attempt[field]) for field in MEASURES)):
            raise ValueError("invalid attempt receipt")
        if (attempt["kind"] == "initial") != (index == 0):
            raise ValueError("result requires exactly one initial attempt first")
        if attempt["kind"] != "challenge":
            final_review_status = attempt["status"]
    if result["status"] == "complete" and final_review_status != "complete":
        raise ValueError("complete result requires a successful final review attempt")
    subtotals, totals = {}, {}
    for field in MEASURES:
        subtotals[field], totals[field] = _sum_measures([attempt[field] for attempt in attempts])
    return {
        **_empty_row(job, fixture=False),
        **result,
        "prompt_sha256": prompt_digest,
        **totals,
        "attempts": [attempt.copy() for attempt in attempts],
        "wall_budget": _budget(subtotals["wall_seconds"], totals["wall_seconds"], WALL_LIMIT),
    }, subtotals["input_tokens"] + subtotals["output_tokens"]


def ledger(jobs: list[tuple[str, str]], results: list[dict]) -> list[dict]:
    """Return assignment-order rows from operator-imported attempt receipts.

    For full and context, comparable describes a measured pair with plain.
    For plain, it describes the primary pair with full. Completion is separate.
    A quality claim also requires the frozen trial and adjudication.
    """
    assigned = _validate_jobs(jobs)
    if not isinstance(results, list):
        raise ValueError("expected a result list")
    imported = {}
    candidates = {}
    for result in results:
        if not isinstance(result, dict) or not _text(result.get("case_id")) or result.get("arm") not in ARMS:
            raise ValueError("invalid result assignment")
        job = result["case_id"], result["arm"]
        if job not in assigned or job in imported:
            raise ValueError("unknown or repeated result assignment")
        row, subtotal = _result_row(job, result)
        candidate = row["candidate_sha256"]
        if candidate is not None and candidates.setdefault(job[0], candidate) != candidate:
            raise ValueError("candidate digests differ across review arms")
        imported[job] = row, subtotal

    by_arm = defaultdict(list)
    rows = {}
    for job in jobs:
        row, subtotal = imported.get(job, (_empty_row(job, fixture=False), 0))
        row.setdefault("wall_budget", "within" if row["fixture"] else "unknown")
        by_arm[job[1]].append((row, subtotal))
        rows[job] = row
    for arm_rows in by_arm.values():
        subtotal = sum(value for _, value in arm_rows)
        known = all(row["input_tokens"] is not None and row["output_tokens"] is not None for row, _ in arm_rows)
        total = subtotal if known else None
        for row, _ in arm_rows:
            row.update(arm_tokens=total, token_budget=_budget(subtotal, total, TOKEN_LIMIT))

    for (case_id, arm), row in rows.items():
        if arm == "plain":
            continue
        plain = rows.get((case_id, "plain"))
        if plain is not None and _comparable_pair(plain, row):
            row["comparable"] = True
            if arm == "full":
                plain["comparable"] = True
    return list(rows.values())


def _comparable_pair(plain: dict, other: dict) -> bool:
    return (
        plain["candidate_sha256"] is not None
        and plain["candidate_sha256"] == other["candidate_sha256"]
        and _identity_match(plain["identity"], other["identity"])
        and all(
            row["token_budget"] == "within" and row["wall_budget"] == "within"
            for row in (plain, other)
        )
    )
