#!/usr/bin/env python3
"""Deterministic V5 review routing: pin requirements and budgets (V5 D1).

``route(plan, packet, policy, available)`` derives the mandatory check
floor from the pinned plan (B4 mode, profile requirements) and the
context packet, then selects eligible reviewer candidates by operator
priority and stable ID under explicit consent, C2 action authorization,
and reserved token/time budgets. Missing required roles yield
``status: incomplete`` — routing never lowers the pinned floor, and
graph/model/scanner output can never substitute for a required role.

Stdlib only. Requires Python 3.11+.
"""

import math

import execution_policy

MODE_ORDER = ("FAST", "STANDARD", "DEEP", "ARCHITECTURE")
RESERVED_CHECKS = frozenset({
    "v5-context", "v5-challenge", "v5-invariant", "v5-graph", "v5-distinct-model",
})
HIGH_RISK_SURFACES = frozenset({"authorization", "tenant", "database"})
ROLE_CHECKS = {
    "primary": None,
    "investigator": None,
    "boundary": None,
    "challenger": "v5-challenge",
    "context": "v5-context",
    "invariant": "v5-invariant",
    "graph": "v5-graph",
}
DEFAULT_BUDGETS = {
    "max_parallel": 2,
    "aggregate_tokens": 120000,
    "trial_seconds": 600,
    "approved": False,
}
_POLICY_KEYS = {"version", "budgets", "graph", "distinct_model"}
_BUDGET_KEYS = {"max_parallel", "aggregate_tokens", "trial_seconds", "approved"}


def validate_policy(policy) -> dict:
    """Validate the versioned routing policy; return merged budgets."""
    if policy is None:
        policy = {}
    if not isinstance(policy, dict):
        raise ValueError("routing policy must be an object")
    unknown = set(policy) - _POLICY_KEYS
    if unknown:
        raise ValueError(f"unknown routing policy keys: {sorted(unknown, key=repr)}")
    if "version" in policy and (type(policy["version"]) is not int or policy["version"] != 1):
        raise ValueError("unsupported routing policy version")
    raw_budgets = policy.get("budgets")
    if raw_budgets is None:
        raw = {}
    elif not isinstance(raw_budgets, dict):
        raise ValueError("routing budgets must be an object")
    else:
        raw = raw_budgets
    if not isinstance(raw, dict):
        raise ValueError("routing budgets must be an object")
    unknown_budgets = set(raw) - _BUDGET_KEYS
    if unknown_budgets:
        raise ValueError(f"unknown routing budget keys: {sorted(unknown_budgets, key=repr)}")
    budgets = dict(DEFAULT_BUDGETS)
    for key in ("max_parallel", "aggregate_tokens", "trial_seconds"):
        if key in raw:
            value = raw[key]
            if type(value) is not int or value <= 0:
                raise ValueError(f"routing budget {key} must be a positive integer")
            budgets[key] = value
    if "approved" in raw:
        if type(raw["approved"]) is not bool:
            raise ValueError("routing budget approval must be boolean")
        budgets["approved"] = raw["approved"]
    if "graph" in policy and policy["graph"] not in ("optional", "required", "disabled"):
        raise ValueError("routing graph mode must be optional, required, or disabled")
    if "distinct_model" in policy and type(policy["distinct_model"]) is not bool:
        raise ValueError("routing distinct_model must be boolean")
    return budgets


def _estimate(value):
    """Return a finite positive numeric estimate, or None when unknown."""
    if type(value) is int:
        return value if value > 0 else None
    if type(value) is not float or not math.isfinite(value) or value <= 0:
        return None
    return value


def _candidate_cost(candidate, budgets, reserved_tokens):
    """Return reserved tokens when eligible, else None."""
    if candidate.get("consent") is not True:
        return None
    if not execution_policy.authorize({"level": candidate.get("level")}, "investigate"):
        return None
    if candidate.get("paid") and not budgets["approved"]:
        return None
    tokens = _estimate(candidate.get("est_tokens"))
    seconds = _estimate(candidate.get("est_seconds"))
    if tokens is None or seconds is None:
        return None
    if seconds > budgets["trial_seconds"]:
        return None
    reserved = int(math.ceil(tokens))
    if reserved_tokens + reserved > budgets["aggregate_tokens"]:
        return None
    return reserved


def route(plan, packet, policy, available) -> dict:
    """Select the smallest permitted review team for ``plan``/``packet``.

    ``policy`` is the operator routing policy (validated, raising
    ValueError on malformed shapes); ``available`` is the candidate list.
    Returns ``{mode, required, jobs, status, omissions, budgets}``.
    """
    budgets = validate_policy(policy)
    plan = plan if isinstance(plan, dict) else {}
    packet = packet if isinstance(packet, dict) else {}
    policy = policy if isinstance(policy, dict) else {}

    modes = [mode for mode in (plan.get("mode"), packet.get("mode")) if mode in MODE_ORDER]
    mode = max(modes, key=MODE_ORDER.index) if modes else "STANDARD"

    raw_signals = packet.get("signals")
    if raw_signals is None:
        signals = set()
    elif isinstance(raw_signals, (list, tuple, set, frozenset)):
        signals = {item for item in raw_signals if isinstance(item, str)}
    else:
        raise ValueError("packet signals must be a list of strings")

    required = []
    plan_checks = plan.get("required_checks")
    if plan_checks is None:
        plan_checks = []
    if not isinstance(plan_checks, list):
        raise ValueError("plan required_checks must be a list")
    for check_id in plan_checks:
        if isinstance(check_id, str) and check_id and check_id not in required:
            required.append(check_id)

    def require(check_id):
        if check_id not in required:
            required.append(check_id)

    has_packet = (isinstance(packet.get("packet_sha256"), str)
                  and bool(packet["packet_sha256"].strip())) or (type(packet.get("version")) is int and packet.get("version") == 1)
    if has_packet:
        require("v5-context")
    if mode in ("STANDARD", "DEEP", "ARCHITECTURE"):
        require("v5-challenge")
    if signals & HIGH_RISK_SURFACES:
        require("v5-invariant")
    if "database" in signals:
        require("database-policy-tests")
    if policy.get("graph") == "required":
        require("v5-graph")
    distinct_model = policy.get("distinct_model") is True or "v5-distinct-model" in required
    if distinct_model:
        require("v5-distinct-model")

    roles = ["primary"]
    if mode != "FAST":
        roles.append("investigator")
    if mode != "FAST" or "v5-challenge" in required or distinct_model:
        roles.append("challenger")
    if mode in ("DEEP", "ARCHITECTURE"):
        roles.append("boundary")
    if "v5-context" in required:
        roles.append("context")
    if "v5-invariant" in required:
        roles.append("invariant")
    if "v5-graph" in required:
        roles.append("graph")

    candidates = available if isinstance(available, list) else []
    jobs = []
    omissions = []
    reserved_tokens = 0
    primary_model = None
    primary_family = None
    used_candidates = set()
    used_candidate_ids = set()
    for role in roles:
        eligible = []
        for candidate in candidates:
            if not isinstance(candidate, dict):
                continue
            if id(candidate) in used_candidates:
                continue
            cand_id = candidate.get("id")
            if not isinstance(cand_id, str) or not cand_id.strip():
                continue
            if cand_id in used_candidate_ids:
                continue
            cand_roles = candidate.get("roles")
            if not isinstance(cand_roles, list) or role not in cand_roles:
                continue
            cost = _candidate_cost(candidate, budgets, reserved_tokens)
            if cost is None:
                continue
            if distinct_model and role in ("primary", "challenger"):
                family = candidate.get("model_family")
                if not isinstance(family, str) or not family.strip():
                    continue
            if role == "challenger" and distinct_model:
                model = candidate.get("model")
                if (not isinstance(model, str) or not model.strip()
                        or not isinstance(primary_model, str) or not primary_model.strip()
                        or model.strip() == primary_model.strip()):
                    continue
                family = candidate.get("model_family")
                if (not isinstance(primary_family, str) or not primary_family.strip()
                        or family.strip().lower() == primary_family.strip().lower()):
                    continue
            priority = candidate.get("priority")
            priority = priority if type(priority) is int else 2 ** 31
            eligible.append((priority, cand_id, candidate, cost))
        eligible.sort(key=lambda item: (item[0], item[1]))
        if not eligible:
            omissions.append(f"missing role: {role}")
            continue
        _, cand_id_for_job, candidate, cost = eligible[0]
        used_candidates.add(id(candidate))
        used_candidate_ids.add(cand_id_for_job)
        reserved_tokens += cost
        if role == "primary":
            primary_model = candidate.get("model")
            primary_family = candidate.get("model_family")
        jobs.append({"role": role, "check_id": ROLE_CHECKS[role],
                     "candidate_id": candidate.get("id"),
                     "provider": candidate.get("provider"),
                     "model": candidate.get("model"),
                     "est_tokens": cost})

    return {"mode": mode,
            "required": sorted(required),
            "jobs": jobs,
            "status": "complete" if len(jobs) == len(roles) else "incomplete",
            "omissions": omissions,
            "budgets": {**budgets,
                        "reserved_tokens": reserved_tokens,
                        "remaining_tokens": budgets["aggregate_tokens"] - reserved_tokens}}
