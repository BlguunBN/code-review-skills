#!/usr/bin/env python3
"""Packet-aware V5 review adapters (V5 D2).

``request(job, packet)`` builds a canonical protocol-v1 request and
validates consent, the C2 execution policy, the remote/export gates, and
the token/time ceilings *without counting an attempt*. ``invoke`` makes
exactly one transport call (never retrying across privacy classes),
validates the returned identity fields against the job/packet,
duplicate-key rejects the payload, binds provider/model/session from
trusted transport metadata, and preserves legitimate partial findings
without coverage. ``parse_v5`` reuses the normalized generic findings
machinery so a ``review-v5`` parser round-trips like the other tools.

Stdlib only. Requires Python 3.11+.
"""

import hashlib
import json
import math
import re

import execution_policy
import review_context
import review_findings

ADAPTER_KINDS = ("cli", "local", "api", "api-broker")
OUTPUT_SCHEMA = {
    "status": "passed | failed | error | unavailable",
    "findings": [{"rule": "str", "path": "str", "line": "int",
                  "severity": "critical | high | medium | low",
                  "title": "str", "summary": "str"}],
    "coverage_paths": ["str"],
    "partial": "bool",
    "usage": {"prompt_tokens": "int | null", "completion_tokens": "int | null"},
    "job_id": "str", "plan_id": "str", "snapshot_id": "str",
    "packet_sha256": "str",
}
_JOB_KEYS = {"job_id", "role", "kind", "model", "effort", "level", "consent",
             "remote", "destination", "policy", "max_tokens", "timeout_seconds", "attempts",
             "provider", "model_revision", "approval_id", "command"}


def _canonical(obj) -> bytes:
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise ValueError(f"adapter payload is not JSON-serializable: {error}") from error


def _validate_job(job) -> None:
    if not isinstance(job, dict):
        raise ValueError("adapter job must be an object")
    unknown = set(job) - _JOB_KEYS
    if unknown:
        raise ValueError(f"unknown adapter job keys: {sorted(unknown, key=repr)}")
    for key in ("job_id", "role", "kind", "model"):
        value = job.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"adapter job {key} must be a non-empty string")
    if job["kind"] not in ADAPTER_KINDS:
        raise ValueError(f"unknown adapter kind: {job['kind']!r}")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", job["role"]):
        raise ValueError("adapter job role must be filesystem-safe")
    level = job.get("level")
    if level is not None and (not isinstance(level, str) or not level.strip()):
        raise ValueError("adapter job level must be a non-empty string")
    policy = job.get("policy")
    if policy is not None and not isinstance(policy, dict):
        raise ValueError("adapter job policy must be an object")
    command = job.get("command")
    if command is not None and (not isinstance(command, list) or not command or any(not isinstance(part, str) or not part for part in command)):
        raise ValueError("adapter job command must be a non-empty list of strings")
    for key in ("max_tokens", "timeout_seconds"):
        value = job.get(key)
        if value is not None and not ((type(value) is int and value > 0) or (type(value) is float and math.isfinite(value) and value > 0)):
            raise ValueError(f"adapter job {key} must be a positive finite number")
        if value is not None and ((key == "timeout_seconds" and value > 86400) or (key == "max_tokens" and value > 10000000)):
            raise ValueError(f"adapter job {key} exceeds the supported ceiling cap")
    attempts = job.get("attempts", 0)
    if type(attempts) is not int or attempts < 0:
        raise ValueError("adapter job attempts must be a non-negative integer")


def _packet_identity(packet):
    if not isinstance(packet, dict) or not packet:
        raise ValueError("context packet must be a non-empty object")
    canonical = _canonical(packet)
    sha = hashlib.sha256(canonical).hexdigest()
    declared = packet.get("packet_sha256")
    if declared is not None and declared != sha:
        raise ValueError("packet sha256 mismatch")
    return canonical, sha


def _authorize(job, policy_object) -> dict:
    """Return validated policy or raise ValueError before any attempt."""
    if job.get("consent") is not True:
        raise ValueError("adapter job requires explicit consent")
    level = job.get("level")
    if not isinstance(level, str) or not level.strip():
        raise ValueError("adapter job level must be an explicit non-empty string")
    held_policy = job.get("policy")
    effective = held_policy if isinstance(held_policy, dict) else (
        policy_object if isinstance(policy_object, dict) else {})
    authorize_policy = dict(effective)
    if not any(isinstance(k, str) and k.lower() == "level" for k in authorize_policy):
        authorize_policy["level"] = level
    if not execution_policy.authorize({"level": level}, "investigate"):
        raise ValueError("adapter job level is not authorized to investigate")
    if not execution_policy.authorize(authorize_policy, "investigate"):
        raise ValueError("adapter job level is not authorized to investigate")
    remote = job.get("remote") is True
    kind = job["kind"]
    if kind in ("api", "api-broker") or remote:
        if not remote:
            raise ValueError("remote adapter requires remote approval")
        destination = job.get("destination")
        if not isinstance(destination, str) or not destination.strip():
            raise ValueError("remote adapter requires an approved destination")
        if not execution_policy.authorize_export(effective, destination):
            raise ValueError("remote adapter destination is not approved for export")
    held_policy = job.get("policy")
    effective = held_policy if held_policy is not None else policy_object
    return effective if isinstance(effective, dict) else {}


def request(job, packet) -> bytes:
    """Build the protocol-v1 request; raises ValueError on any denial.

    Never increments ``attempts`` and never touches a transport: denial
    happens before any dispatch decision is recorded.
    """
    _validate_job(job)
    _authorize(job, job.get("policy"))
    canonical, sha = _packet_identity(packet)
    payload = {
        "protocol": 1,
        "job_id": job["job_id"],
        "role": job["role"],
        "kind": job["kind"],
        "provider": job.get("provider"),
        "model": job.get("model"),
        "effort": job.get("effort"),
        "snapshot_id": packet.get("snapshot_id"),
        "plan_id": packet.get("plan_id"),
        "packet_sha256": sha,
        "packet": canonical.decode("utf-8"),
        "output_schema": OUTPUT_SCHEMA,
        "ceilings": {
            "max_tokens": job.get("max_tokens"),
            "timeout_seconds": job.get("timeout_seconds"),
        },
    }
    return _canonical(payload)


def _reject_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _usage_counters(value):
    """Return (prompt, completion) with unknown counters as None."""
    if value is None:
        return None, None
    if not isinstance(value, dict):
        raise ValueError("usage must be an object or null")
    out = []
    for key in ("prompt_tokens", "completion_tokens"):
        counter = value.get(key)
        if counter is None:
            out.append(None)
        elif type(counter) is int and counter >= 0:
            out.append(counter)
        else:
            raise ValueError(f"usage {key} must be a non-negative integer or null")
    return out[0], out[1]


def invoke(job, packet, transport) -> dict:
    """Run one authorized transport call and validate its response.

    Identity failures raise ValueError. Timeout/auth/transport failures
    return structured error dicts with ``attempts == 1`` and never retry.
    """
    if not callable(transport):
        raise ValueError("adapter transport must be callable")
    raw_request = request(job, packet)
    _, sha = _packet_identity(packet)
    kind = job["kind"]
    job["attempts"] = job.get("attempts", 0) + 1
    try:
        response = transport(raw_request, kind, job.get("timeout_seconds"))
    except TimeoutError:
        return {"status": "error", "error": "timeout", "attempts": job["attempts"],
                "findings": [], "coverage_paths": [], "partial": False,
                "provider": None, "model": None, "session_id": None,
                "usage": {"prompt_tokens": None, "completion_tokens": None}}
    except OverflowError as error:
        return {"status": "error", "error": f"transport-error: {error}", "attempts": job["attempts"],
                "findings": [], "coverage_paths": [], "partial": False,
                "provider": None, "model": None, "session_id": None,
                "usage": {"prompt_tokens": None, "completion_tokens": None}}
    except PermissionError:
        return {"status": "unavailable", "error": "unavailable-auth", "attempts": job["attempts"],
                "findings": [], "coverage_paths": [], "partial": False,
                "provider": None, "model": None, "session_id": None,
                "usage": {"prompt_tokens": None, "completion_tokens": None}}
    except OSError as error:
        return {"status": "error", "error": f"transport-error: {error}", "attempts": job["attempts"],
                "findings": [], "coverage_paths": [], "partial": False,
                "provider": None, "model": None, "session_id": None,
                "usage": {"prompt_tokens": None, "completion_tokens": None}}
    if not isinstance(response, dict):
        raise ValueError("adapter transport must return an object")
    data = response.get("data")
    meta = response.get("meta")
    if isinstance(data, (str, bytes)):
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        parsed = json.loads(text, object_pairs_hook=_reject_duplicates)
    else:
        parsed = data
    if not isinstance(parsed, dict):
        raise ValueError("adapter response must be an object")
    if not isinstance(meta, dict):
        raise ValueError("adapter transport metadata is required")
    provider, model, session_id = meta.get("provider"), meta.get("model"), meta.get("session_id")
    revision, execution_receipt = meta.get("revision"), meta.get("execution_receipt")
    if not all(isinstance(v, str) and v.strip() for v in (provider, model, session_id)):
        raise ValueError("adapter transport metadata must bind provider, model, and session_id")
    if not isinstance(revision, str) or not revision.strip():
        raise ValueError("adapter transport metadata must bind a model revision")
    if not isinstance(execution_receipt, str) or not execution_receipt.strip():
        raise ValueError("adapter transport metadata must bind an execution receipt")
    for field in ("provider", "model", "revision", "session_id"):
        declared = parsed.get(field)
        if declared is not None and declared != meta.get(field):
            raise ValueError(f"adapter response {field} disagrees with trusted transport metadata")
    for key, expected in (("job_id", job["job_id"]), ("plan_id", packet.get("plan_id")),
                          ("snapshot_id", packet.get("snapshot_id")), ("packet_sha256", sha)):
        if expected is not None and parsed.get(key) != expected:
            raise ValueError(f"adapter response {key} mismatch")
    echo = parsed.get("echo")
    if isinstance(echo, dict):
        if echo.get("job_id", job["job_id"]) != job["job_id"] or echo.get("packet_sha256", sha) != sha:
            raise ValueError("adapter response echo mismatch")
    status = parsed.get("status")
    if status not in ("passed", "failed", "error", "unavailable"):
        raise ValueError("adapter response status is invalid")
    findings = parsed.get("findings")
    if findings is None:
        findings = []
    if not isinstance(findings, list):
        raise ValueError("adapter response findings must be a list")
    if "partial" in parsed and not isinstance(parsed.get("partial"), bool):
        raise ValueError("adapter response partial must be a boolean")
    partial = parsed.get("partial") is True
    coverage_raw = parsed.get("coverage_paths")
    if coverage_raw is None:
        coverage_raw = []
    if not isinstance(coverage_raw, list) or not all(isinstance(p, str) for p in coverage_raw):
        raise ValueError("adapter response coverage_paths must be a list of strings")
    coverage = [] if partial else coverage_raw
    invariants = parsed.get("invariants")
    if invariants is None:
        invariants = []
    if not isinstance(invariants, list):
        raise ValueError("adapter response invariants must be a list")
    prompt_tokens, completion_tokens = _usage_counters(parsed.get("usage"))
    return {"status": status, "findings": findings, "coverage_paths": coverage,
            "invariants": invariants, "partial": partial,
            "provider": provider.strip(), "model": model.strip(), "session_id": session_id.strip(),
            "revision": revision.strip(), "execution_receipt": execution_receipt.strip(),
            "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens},
            "attempts": job["attempts"], "raw": parsed}


def parse_v5(data, repo) -> list:
    """Parse a V5 adapter payload with the normalized generic machinery."""
    payload = data
    if isinstance(data, (str, bytes)):
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        payload = json.loads(text, object_pairs_hook=_reject_duplicates)
    if not isinstance(payload, dict):
        raise ValueError("V5 payload must be an object")
    findings = payload.get("findings")
    if not isinstance(findings, list):
        raise ValueError("V5 payload findings must be a list")
    return review_findings.generic_parse(payload, repo, "review-v5", strict=False)[0]
