#!/usr/bin/env python3
"""Offline V5 release qualification and paired evaluation summary (V5 D6).

``release_status(evidence)`` derives independent claim booleans from
operator-supplied evidence only: a fixture pass never supports a live
claim, sealed results and fresh per-backend/per-language qualifications
are required, every metric threshold and the paired interval criteria
must be present, and the full-vs-plain paired contrast is the only
primary product contrast. It also emits explicit state labels so fixture,
preview, hostile-qualification and quality states never read as a generic
PASS or release qualification. ``--fixture`` emits the A3 60-row dry run
(20 cases x plain/context/full identical snapshots, all live claims false),
``--trial PATH`` evaluates an evidence JSON file that points at a frozen
A5 trial directory, and ``--live POLICY`` only validates that POLICY
declares a frozen assignment, a candidate root, and explicit approval —
it never calls a provider and never mounts benchmark keys.

Stdlib only. Requires Python 3.11+.
"""

import argparse
import json
import re
import sys
from pathlib import Path

import v5_metrics
import v5_trial

THRESHOLDS = dict(v5_metrics.TARGETS)
_LOWER_IS_BETTER = {"clean_false_block_rate", "duplicate_share"}
_ARMS = ("plain", "context", "full")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_LIVE_POLICY_KEYS = {"frozen_assignment", "assignment", "candidate_root", "approved"}


def _is_number(value):
    return type(value) in (int, float) and value == value and value not in (float("inf"), float("-inf"))


def _is_text(value):
    return isinstance(value, str) and bool(value.strip())


def _is_digest(value):
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def _load_json(path):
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
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError(f"invalid JSON number: {value}")),
        )
    except OSError as error:
        raise ValueError(f"cannot read {path.name}: {error}") from error
    except json.JSONDecodeError as error:
        raise ValueError(f"invalid JSON in {path.name}: {error}") from error


def _sealed_complete(evidence):
    sealed = evidence.get("sealed_results")
    if not isinstance(sealed, dict):
        return False
    count = sealed.get("count")
    return (sealed.get("complete") is True and sealed.get("sealed_only") is True
            and type(count) is int and count >= 150)


def _qualification_pairs(entries, *, require_state):
    if not isinstance(entries, list) or not entries:
        return None
    pairs = set()
    for entry in entries:
        if not isinstance(entry, dict):
            return None
        backend, language = entry.get("backend"), entry.get("language")
        if not (_is_text(backend) and _is_text(language)):
            return None
        pair = (backend.strip(), language.strip())
        if pair in pairs:
            return None
        if require_state:
            if entry.get("qualified") is not True or entry.get("fresh") is not True:
                return None
        pairs.add(pair)
    return pairs


def _qualifications_valid(evidence):
    required = _qualification_pairs(evidence.get("required_qualifications"), require_state=False)
    qualified = _qualification_pairs(evidence.get("qualifications"), require_state=True)
    if not required or not qualified:
        return False
    return required.issubset(qualified)


def _required_languages(evidence):
    required = evidence.get("required_qualifications")
    if not isinstance(required, list):
        return set()
    languages = set()
    for entry in required:
        if isinstance(entry, dict) and _is_text(entry.get("language")):
            languages.add(entry["language"].strip())
    return languages


def _graph_qualified(evidence):
    graph = evidence.get("graph")
    if not isinstance(graph, dict) or graph.get("qualified") is not True:
        return False
    if not _is_text(graph.get("backend")):
        return False
    languages = graph.get("languages")
    if (not isinstance(languages, list) or not languages
            or not all(_is_text(item) for item in languages)
            or len(set(languages)) != len(languages)):
        return False
    return _required_languages(evidence).issubset({item.strip() for item in languages})


def _preview_ready(evidence):
    preview = evidence.get("preview")
    if not isinstance(preview, dict) or preview.get("status") != "complete":
        return False
    digest = preview.get("packet_sha256", preview.get("sha256"))
    return _is_digest(digest)


def _custody_valid(evidence):
    custody = evidence.get("custody")
    if not isinstance(custody, dict):
        return False
    return (_is_digest(custody.get("sealed_manifest_sha256"))
            and _is_text(custody.get("operator"))
            and _is_text(custody.get("environment")))


def _paired_positive(paired, key, arm):
    entry = paired.get(key) if isinstance(paired, dict) else None
    if not isinstance(entry, dict):
        return False
    if entry.get("arm") != arm or entry.get("baseline") != "plain":
        return False
    if entry.get("claim_allowed") is not True:
        return False
    if entry.get("precision_regression") is not False:
        return False
    if not (_is_number(entry.get("effect")) and entry["effect"] > 0):
        return False
    interval = entry.get("confidence_interval")
    if not isinstance(interval, dict) or interval.get("level") != 0.95:
        return False
    lower, upper = interval.get("lower"), interval.get("upper")
    return (_is_number(lower) and _is_number(upper)
            and lower > 0 and upper >= lower)


def _metric_failures(metrics):
    failures = []
    if isinstance(metrics, dict) and metrics.get("quality_metrics_withheld") is True:
        failures.append("metrics-withheld")
    if not isinstance(metrics, dict):
        metrics = {}
    for name, threshold in THRESHOLDS.items():
        value = metrics.get(name)
        if not _is_number(value) or not 0 <= value <= 1:
            failures.append(f"threshold:{name}")
        elif name in _LOWER_IS_BETTER:
            if value > threshold:
                failures.append(f"threshold:{name}")
        elif value < threshold:
            failures.append(f"threshold:{name}")
    return failures


def _labels(result, source):
    labels = []
    if source == "fixture":
        labels.append("FIXTURE_VALIDATED")
    if result["preview_ready"]:
        labels.append("PREVIEW_READY")
    labels.append("HOSTILE_QUALIFIED" if result["hostile_ready"] else
                  "HOSTILE_QUALIFICATION_PENDING")
    labels.append("CONTEXT_ESTABLISHED" if result["context_claim"] else
                  "CONTEXT_NOT_ESTABLISHED")
    labels.append("QUALITY_ESTABLISHED" if result["quality_claim"] else
                  "QUALITY_NOT_ESTABLISHED")
    if result["release_qualified"]:
        labels.append("RELEASE_QUALIFIED")
    return labels


def release_status(evidence, *, evidence_source="operator-supplied") -> dict:
    """Derive independent claim booleans from operator evidence; never raises."""
    source = evidence_source if evidence_source in (
        "fixture", "sealed-trial", "policy-only", "operator-supplied"
    ) else "operator-supplied"
    try:
        result = _release_status(evidence, source)
    except Exception as error:  # noqa: BLE001 - malformed evidence must fail closed
        result = {"preview_ready": False, "hostile_ready": False,
                  "context_claim": False, "quality_claim": False,
                  "release_qualified": False,
                  "missing": [f"invalid-evidence:{type(error).__name__}: {error}"]}
    result["evidence_source"] = source
    result["labels"] = _labels(result, source)
    return result


def _release_status(evidence, source) -> dict:
    if not isinstance(evidence, dict):
        evidence = {}
    missing = []

    sealed = _sealed_complete(evidence)
    if not sealed:
        missing.append("sealed-results")

    quals_valid = _qualifications_valid(evidence)
    if not quals_valid:
        missing.append("qualification")

    graph_ok = _graph_qualified(evidence)
    if not graph_ok:
        missing.append("real-graph")

    controls_ok = evidence.get("controls_available") is True
    if not controls_ok:
        missing.append("controls")

    budget_ok = evidence.get("budget_parity") is True
    if not budget_ok:
        missing.append("budget-parity")

    preview_ready = _preview_ready(evidence)
    if not preview_ready:
        missing.append("preview")

    custody_ok = _custody_valid(evidence)
    if not custody_ok:
        missing.append("custody")

    paired = evidence.get("paired")
    context_positive = _paired_positive(paired, "context_vs_plain", "context")
    full_positive = _paired_positive(paired, "full_vs_plain", "full")
    if not context_positive:
        missing.append("paired-context")
    if not full_positive:
        missing.append("paired-full")

    profile_flag = evidence.get("profile_requires_distinct_model")
    distinct_ok = True
    if type(profile_flag) is not bool:
        distinct_ok = False
        missing.append("profile-requires-distinct-model")
    elif profile_flag is True and evidence.get("distinct_model_trial") is not True:
        distinct_ok = False
        missing.append("distinct-model")

    metric_failures = _metric_failures(evidence.get("metrics"))
    missing.extend(metric_failures)
    context_metrics = evidence.get("context_metrics")
    if isinstance(context_metrics, dict):
        context_failures = _metric_failures(context_metrics)
    else:
        context_failures = ["metrics"]
    missing.extend(f"context-{item}" for item in context_failures)

    hostile_ready = bool(quals_valid and graph_ok and controls_ok)
    context_claim = bool(sealed and quals_valid and controls_ok and budget_ok and distinct_ok
                         and custody_ok and context_positive and not context_failures)
    quality_claim = bool(sealed and quals_valid and graph_ok and controls_ok
                         and budget_ok and full_positive and distinct_ok
                         and custody_ok and not metric_failures)

    ordered_missing = sorted(set(missing))
    release_qualified = bool(
        source == "sealed-trial" and preview_ready and hostile_ready
        and quality_claim and custody_ok and not ordered_missing)
    return {"preview_ready": preview_ready,
            "hostile_ready": hostile_ready,
            "context_claim": context_claim,
            "quality_claim": quality_claim,
            "release_qualified": release_qualified,
            "missing": ordered_missing}


def fixture_rows():
    """Return the A3 60-row dry-run ledger (20 cases x plain/context/full)."""
    ids = [f"case-{index:02d}" for index in range(20)]
    jobs = v5_trial.assign(ids, 0)
    return v5_trial.ledger(jobs, v5_trial.fixture_results(jobs))


def _trial_evidence(data, base_dir):
    if not isinstance(data, dict):
        raise ValueError("trial evidence must be a JSON object")
    trial_dir = data.get("trial_dir")
    if not _is_text(trial_dir):
        raise ValueError("trial evidence requires a trial_dir")
    root = Path(trial_dir)
    if not root.is_absolute():
        root = base_dir / root
    if not root.is_dir():
        raise ValueError("trial_dir is not a directory")
    try:
        if root.resolve().is_relative_to(Path.cwd().resolve()):
            raise ValueError("sealed trial directory must stay outside the candidate repository")
    except OSError as error:
        raise ValueError("trial_dir could not be resolved") from error
    manifest = _load_json(root / "trial.json")
    seed = manifest.get("seed") if isinstance(manifest, dict) else None
    if type(seed) is not int or seed < 0:
        raise ValueError("trial manifest requires a nonnegative integer seed")
    ledger_rows = _load_json(root / "ledger.json")
    if (not isinstance(ledger_rows, list) or not ledger_rows
            or any(not isinstance(row, dict) or row.get("fixture") is not False
                   for row in ledger_rows)):
        raise ValueError("trial ledger must contain measured non-fixture rows")
    summary = v5_metrics.score_trial(root, "full", seed)
    if summary.get("sealed_claims_only") is not True:
        raise ValueError("trial summary must be sealed-claims-only")
    sealed_cases = summary["summaries"]["full"]["assigned"]
    sealed_rows = sealed_cases * len(_ARMS)
    evidence = {
        "sealed_results": {"complete": sealed_cases >= 150, "count": sealed_cases,
                           "rows": sealed_rows, "sealed_only": True},
        "paired": {
            "context_vs_plain": summary["contrasts"]["context"],
            "full_vs_plain": summary["contrasts"]["full"],
        },
        "metrics": summary["summaries"]["full"],
        "context_metrics": summary["summaries"]["context"],
    }
    for key in ("preview", "custody", "required_qualifications", "qualifications", "graph",
                "controls_available", "budget_parity", "profile_requires_distinct_model",
                "distinct_model_trial"):
        if key in data:
            evidence[key] = data[key]
    custody = evidence.get("custody")
    if (not isinstance(custody, dict)
            or custody.get("sealed_manifest_sha256") != summary.get("source_inventory_sha256")):
        raise ValueError("custody sealed manifest digest does not match frozen trial inventory")
    return evidence, sealed_rows


def _main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="V5 offline release qualification (no live arms)")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--fixture", action="store_true", help="emit the 60-row dry run")
    group.add_argument("--trial", metavar="PATH",
                       help="evaluate a trial evidence JSON pointing at a frozen A5 trial directory")
    group.add_argument("--live", metavar="POLICY", help="validate an operator live-run POLICY (inert)")
    args = parser.parse_args(argv)
    try:
        if args.fixture:
            print(json.dumps({"rows": fixture_rows(),
                              "claims": release_status({"fixture_pass": True},
                                                       evidence_source="fixture")},
                             indent=2, sort_keys=True))
            return 0
        if args.trial:
            path = Path(args.trial)
            evidence, sealed_count = _trial_evidence(_load_json(path), path.parent)
            print(json.dumps({"rows": sealed_count,
                              "claims": release_status(evidence,
                                                       evidence_source="sealed-trial")},
                             indent=2, sort_keys=True))
            return 0
        path = Path(args.live)
        policy = _load_json(path)
        if not isinstance(policy, dict):
            raise ValueError("live POLICY must be a JSON object")
        unknown = set(policy) - _LIVE_POLICY_KEYS
        if unknown:
            raise ValueError(f"live POLICY has unknown keys: {', '.join(sorted(unknown))}")
        frozen = policy.get("frozen_assignment", policy.get("assignment"))
        candidate_root = policy.get("candidate_root")
        if not _is_text(frozen):
            raise ValueError("live POLICY requires a frozen assignment file")
        if not _is_text(candidate_root):
            raise ValueError("live POLICY requires a candidate_root")
        if policy.get("approved") is not True:
            raise ValueError("live POLICY requires approved: true")
        claims = release_status({"fixture_pass": False}, evidence_source="policy-only")
        claims["missing"] = sorted(set(claims["missing"]) | {"live-run-not-executed"})
        claims["release_qualified"] = False
        claims["labels"] = _labels(claims, "policy-only")
        print(json.dumps({"claims": claims}, indent=2, sort_keys=True))
        return 0
    except (ValueError, OSError, json.JSONDecodeError) as error:
        print(f"v5_release: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(_main())
