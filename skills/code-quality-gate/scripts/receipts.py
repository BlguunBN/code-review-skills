#!/usr/bin/env python3
"""Supervisor-finalized execution receipts (V5 C4).

Worker output is never trusted at face value. ``finalize`` records a
completed job's artifacts under supervisor-owned staging
(``raw/jobs/JOB_ID/.staging-<uuid>``), hashing each artifact as it is
written, then publishes the whole directory exactly once. The receipt
binds the job identity (plan, snapshot, policy, tool/image, config,
context, authority, reviewer) to per-artifact hashes; a
``ledger.json`` producer record beside it binds the receipt file's own
digest. ``verify_receipt`` recomputes every hash and deep-matches an
expected identity subset — worker-supplied paths, statuses, assertions
and digests carry no authority until the supervisor finalizes them.

Stdlib only. Requires Python 3.11+.
"""

import hashlib
import json
import re
import shutil
import uuid
from pathlib import Path

_JOB_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_KIND = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_IDENTITY_FIELDS = (
    "plan_id", "snapshot_id", "policy_id", "tool", "tool_version", "image",
    "context_sha256", "config_sha256", "inputs_inventory_sha256",
    "authority", "reviewer", "started_at", "ended_at", "rules",
)
_CHUNK = 1024 * 1024


def _is_link(path):
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if is_junction is not None and is_junction():
        return True
    try:
        return bool(path.lstat().st_file_attributes & 0x400)
    except (OSError, AttributeError):
        return False


def _require_clean_dir(path):
    if path.exists() and _is_link(path):
        raise ValueError(f"run artifact path is a link: {path.name}")


def _stream_hash(path):
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _validate_identity(job):
    for field in _IDENTITY_FIELDS:
        value = job.get(field)
        if value is None or field == "rules":
            continue
        if not isinstance(value, str) or not value or "\\" in value or "\x00" in value or any(ord(char) < 32 for char in value):
            raise ValueError(f"job identity field is not a safe string: {field}")
    if not job.get("plan_id") or not job.get("snapshot_id") or not job.get("tool"):
        raise ValueError("job identity requires plan_id, snapshot_id, and tool")


def _validate_artifacts(result):
    artifacts = result.get("artifacts")
    if artifacts is None:
        return []
    if not isinstance(artifacts, list):
        raise ValueError("result artifacts must be a list")
    seen = set()
    validated = []
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            raise ValueError("result artifact must be an object")
        kind = artifact.get("kind")
        seq = artifact.get("seq")
        data = artifact.get("data")
        if not isinstance(kind, str) or not _KIND.fullmatch(kind):
            raise ValueError("artifact kind is not an allowlisted name")
        if type(seq) is not int or seq < 0:
            raise ValueError("artifact sequence must be a non-negative integer")
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError("artifact data must be bytes")
        name = f"{kind}-{seq}.bin"
        if name in seen:
            raise ValueError(f"duplicate artifact name: {name}")
        seen.add(name)
        validated.append((kind, seq, bytes(data), name))
    return validated


def _finalize_inner(root: Path, job: dict, result: dict) -> dict:
    """Publish a job's artifacts and receipt exactly once under ``root``.

    ``job`` carries the supervisor-side identity (see module docstring);
    ``result`` is the trusted transport record (exit code, seconds, error,
    artifacts). Returns the receipt document plus its ``receipt_sha256``.
    Raises ``ValueError`` for invalid identity, duplicates, linked paths,
    or a job that was already finalized.
    """
    root = Path(root)
    if not isinstance(job, dict) or not isinstance(result, dict):
        raise ValueError("job and result must be objects")
    job_id = job.get("id")
    if not isinstance(job_id, str) or not _JOB_ID.fullmatch(job_id):
        raise ValueError("job id is not a valid supervisor job identity")
    _validate_identity(job)
    exit_code = result.get("exit_code")
    if exit_code is not None and type(exit_code) is not int:
        raise ValueError("result exit_code must be an integer or null")
    seconds = result.get("seconds")
    seconds = float(seconds) if type(seconds) in (int, float) else 0.0
    error = result.get("error")
    if error is not None and not isinstance(error, str):
        raise ValueError("result error must be a string or null")
    artifacts = _validate_artifacts(result)

    jobs_dir = root / "raw" / "jobs"
    for component in (root / "raw", jobs_dir):
        _require_clean_dir(component)
    jobs_dir.mkdir(parents=True, exist_ok=True)
    _require_clean_dir(jobs_dir)
    dest = jobs_dir / job_id
    if dest.exists():
        raise ValueError(f"job already finalized: {job_id}")
    staging = jobs_dir / f".staging-{uuid.uuid4().hex}"
    staging.mkdir()
    try:
        entries = []
        for kind, seq, data, name in artifacts:
            written = staging / name
            digest = hashlib.sha256()
            size = 0
            with written.open("wb") as handle:
                for start in range(0, len(data), _CHUNK):
                    chunk = data[start:start + _CHUNK]
                    handle.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
            entries.append({"kind": kind, "seq": seq,
                            "reference": f"raw/jobs/{job_id}/{name}",
                            "sha256": digest.hexdigest(), "size": size})
        receipt = {"version": 1, "job_id": job_id, "exit_code": exit_code,
                   "seconds": seconds, "error": error, "artifacts": entries}
        for field in _IDENTITY_FIELDS:
            receipt[field] = job.get(field)
        receipt_bytes = json.dumps(receipt, sort_keys=True,
                                   separators=(",", ":")).encode("utf-8")
        (staging / "receipt.json").write_bytes(receipt_bytes)
        receipt_sha256 = hashlib.sha256(receipt_bytes).hexdigest()
        ledger = {"job_id": job_id, "receipt_sha256": receipt_sha256}
        (staging / "ledger.json").write_text(
            json.dumps(ledger, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
        if dest.exists():
            raise ValueError(f"job already finalized: {job_id}")
        staging.replace(dest)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return dict(receipt, receipt_sha256=receipt_sha256)


def finalize(root: Path, job: dict, result: dict) -> dict:
    """Finalize a receipt, normalizing environmental failures to ValueError."""
    try:
        return _finalize_inner(root, job, result)
    except (OSError, TypeError) as error:
        raise ValueError(f"receipt finalization failed: {error}") from error


def verify_receipt(root: Path, receipt: dict, expected: dict) -> None:
    """Recompute a finalized receipt; raise ``ValueError`` on any mismatch.

    ``expected`` is matched per key by exact (nested) equality against
    the receipt. The receipt file and supervisor ledger must agree with the
    supplied document, and every artifact is rehashed from disk.
    """
    root = Path(root)
    if not isinstance(receipt, dict) or not isinstance(expected, dict):
        raise ValueError("receipt and expected identity must be objects")
    expected = dict(expected)
    if "id" in expected:
        alias = expected.pop("id")
        if expected.get("job_id", alias) != alias:
            raise ValueError("receipt identity mismatch for id")
        expected["job_id"] = alias
    for key, value in expected.items():
        if key not in receipt or receipt[key] != value:
            raise ValueError(f"receipt identity mismatch for {key}")
    job_id = receipt.get("job_id")
    if not isinstance(job_id, str) or not _JOB_ID.fullmatch(job_id):
        raise ValueError("receipt job identity is invalid")
    jobs_dir = root / "raw" / "jobs"
    job_dir = jobs_dir / job_id
    for component in (root / "raw", jobs_dir, job_dir):
        _require_clean_dir(component)
    receipt_path = job_dir / "receipt.json"
    if not receipt_path.is_file():
        raise ValueError("receipt document is missing")
    try:
        stored = json.loads(receipt_path.read_bytes().decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError(f"receipt document is not valid JSON ({error})") from error
    supplied = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
    if stored != supplied:
        raise ValueError("receipt document does not match the supplied receipt")
    ledger_path = job_dir / "ledger.json"
    if not ledger_path.is_file():
        raise ValueError("producer record is missing")
    try:
        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError(f"producer record is not valid JSON ({error})") from error
    if not isinstance(ledger, dict) or ledger.get("job_id") != job_id:
        raise ValueError("producer record job identity mismatch")
    receipt_digest, _ = _stream_hash(receipt_path)
    if receipt.get("receipt_sha256") is not None and receipt["receipt_sha256"] != receipt_digest:
        raise ValueError("receipt digest mismatch")
    if ledger.get("receipt_sha256") != receipt_digest:
        raise ValueError("producer record does not bind the receipt document")
    artifacts = receipt.get("artifacts")
    if not isinstance(artifacts, list):
        raise ValueError("receipt artifacts must be a list")
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            raise ValueError("receipt artifact must be an object")
        kind, seq = artifact.get("kind"), artifact.get("seq")
        if not isinstance(kind, str) or not _KIND.fullmatch(kind):
            raise ValueError("receipt artifact kind is invalid")
        if type(seq) is not int or seq < 0:
            raise ValueError("receipt artifact sequence is invalid")
        reference = f"raw/jobs/{job_id}/{kind}-{seq}.bin"
        if artifact.get("reference") != reference:
            raise ValueError("receipt artifact reference is not canonical")
        path = root / reference
        if _is_link(path) or not path.is_file():
            raise ValueError(f"receipt artifact is missing: {reference}")
        digest, size = _stream_hash(path)
        if digest != artifact.get("sha256") or size != artifact.get("size"):
            raise ValueError(f"receipt artifact hash mismatch: {reference}")
