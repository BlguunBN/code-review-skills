#!/usr/bin/env python3
"""Disposable isolated worker lane for untrusted jobs (V5 C3).

Builds a fixed, pinned container invocation (digest-pinned image, pull
disabled, no network, read-only root, all capabilities dropped, resource
limits mandatory, nonroot user) and executes candidate-adjacent work only
inside it. A missing runtime NEVER falls back to running on the host:
``execute`` returns an unavailable result instead.

The worker speaks a supervised frame protocol on stdout: UTF-8 JSON lines
``{"kind", "seq", "payload"}`` where kind is allowlisted (``artifact``,
``log``, ``final``), seq is zero-based and strictly increasing, and payload
is base64. Unknown kinds, repeated/out-of-order sequences, malformed
frames, frames after ``final``, and streams over the 8 MiB cap are
rejected with the artifacts dropped. Decoded ``log`` payloads become the
result stdout; ``artifact`` payloads are returned as artifact records.
Artifact frames may carry an optional ``artifact_kind`` (validated against
the receipts kind pattern, default ``artifact``) naming the artifact
subtype (e.g. ``database-proof``).

Stdlib only. Requires Python 3.11+.
"""

import base64
import binascii
import json
import os
import re
import subprocess
import threading
import time
import uuid
from pathlib import Path

KINDS = {"capture", "execute"}
FRAME_KINDS = {"artifact", "log", "final"}
_ARTIFACT_KIND = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
STREAM_CAP = 8 * 1024 * 1024
MAX_TIMEOUT = 1800
_DEFAULT_ENTRYPOINTS = {"capture": "/opt/reviewgate/capture", "execute": "/opt/reviewgate/run"}
_JOB_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._\-/:]*@sha256:[0-9a-f]{64}")
_MEMORY = re.compile(r"([0-9]+(?:\.[0-9]+)?)([bBkKmMgG]?)")
_NUMBER = re.compile(r"([0-9]+(?:\.[0-9]+)?)")


def _clean_path(value):
    """Absolute mount path safe to embed in a volume spec.

    Rejects traversal, the bare root, whitespace/control characters, and
    the field separators ``:``/``=``/``,`` (a leading Windows drive colon
    at index 1 is the sole exception).
    """
    if not isinstance(value, str) or not _is_absolute(value):
        return False
    if any(ord(char) < 32 or char.isspace() for char in value):
        return False
    body = value[2:] if len(value) > 1 and value[1] == ":" and value[0].isalpha() else value
    if any(char in body for char in ":,,="):
        return False
    stripped = body.strip("/\\")
    if not stripped:
        return False
    parts = [part for part in re.split(r"[\\/]+", body) if part not in ("", ".")]
    return ".." not in parts


def _positive_quantity(value, suffixes=False):
    """Return the canonical positive quantity string, or None when invalid."""
    if type(value) in (int, float):
        return str(value) if value > 0 else None
    if not isinstance(value, str):
        return None
    text = value.strip()
    match = _MEMORY.fullmatch(text) if suffixes else _NUMBER.fullmatch(text)
    if not match:
        return None
    return text if float(match.group(1)) > 0 else None


def _is_absolute(value):
    return isinstance(value, str) and bool(value) and (
        value.startswith("/") or bool(re.match(r"^[A-Za-z]:[\\/]", value)))


def validate_policy(policy):
    """Validate a worker policy; raise ValueError on any unsafe shape."""
    if not isinstance(policy, dict):
        raise ValueError("worker policy must be an object")
    runtime = policy.get("runtime")
    if not _is_absolute(runtime):
        raise ValueError("worker runtime must be an absolute operator path")
    image = policy.get("image")
    if not isinstance(image, str) or not _IMAGE.fullmatch(image):
        raise ValueError("worker image must be pinned by digest (name@sha256:<64 hex>)")
    if policy.get("network", "none") != "none":
        raise ValueError("worker network must be none")
    uid = policy.get("uid")
    if type(uid) is not int or not 0 < uid <= 1_000_000:
        raise ValueError("worker must run as a nonroot uid")
    limits = policy.get("limits")
    if not isinstance(limits, dict):
        raise ValueError("worker resource limits are required (cgroup enforcement)")
    memory, cpus, pids = limits.get("memory"), limits.get("cpus"), limits.get("pids")
    if _positive_quantity(memory, suffixes=True) is None \
            or _positive_quantity(cpus) is None \
            or type(pids) is not int or pids <= 0:
        raise ValueError("worker resource limits require positive memory, cpus, and pids")
    entrypoints = policy.get("entrypoints") or _DEFAULT_ENTRYPOINTS
    if not isinstance(entrypoints, dict) or any(
            kind not in entrypoints or not _clean_path(entrypoints.get(kind))
            or not entrypoints[kind].startswith("/opt/reviewgate/")
            for kind in KINDS):
        raise ValueError("worker entrypoints must pin capture and execute paths under /opt/reviewgate")
    return policy


def _validate_job(job):
    if not isinstance(job, dict):
        raise ValueError("worker job must be an object")
    job_id = job.get("id")
    if not isinstance(job_id, str) or not _JOB_ID.fullmatch(job_id):
        raise ValueError("worker job id is invalid")
    if job.get("kind") not in KINDS:
        raise ValueError("worker job kind is not allowlisted")
    if not _clean_path(job.get("bundle")):
        raise ValueError("worker bundle must be an absolute path without traversal")
    tools = job.get("tools") or []
    if not isinstance(tools, list) or any(not _clean_path(tool) for tool in tools):
        raise ValueError("worker tool mounts must be absolute paths")
    scratch = job.get("scratch")
    if not _clean_path(scratch):
        raise ValueError("worker scratch must be an absolute path")
    mounts = job.get("mounts") or []
    if not isinstance(mounts, list):
        raise ValueError("worker mounts must be a list")
    for mount in mounts:
        if not isinstance(mount, dict) or not _clean_path(mount.get("source")) \
                or not _clean_path(mount.get("destination")):
            raise ValueError("worker mount paths must be absolute without traversal")
        read_only = mount.get("read_only", True)
        if type(read_only) is not bool:
            raise ValueError("worker mount read_only must be a boolean")
        if read_only is False and mount.get("source") != scratch:
            raise ValueError("writable mounts are limited to the bounded job scratch")
    timeout = job.get("timeout", MAX_TIMEOUT)
    if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT:
        raise ValueError("worker job timeout must be between 1 and 1800 seconds")
    command = job.get("command") or []
    if not isinstance(command, list) or not command \
            or not all(isinstance(part, str) for part in command):
        raise ValueError("worker command must be a non-empty list of strings")
    return job_id, timeout


def build_argv(job, policy):
    """Build the fixed isolation argv for ``job`` under ``policy``."""
    validate_policy(policy)
    job_id, _timeout = _validate_job(job)
    limits = policy["limits"]
    entrypoints = policy.get("entrypoints") or _DEFAULT_ENTRYPOINTS
    argv = [
        policy["runtime"], "run", "--rm", "--pull=never", "--network=none",
        "--read-only", "--cap-drop=all", "--security-opt=no-new-privileges",
        f"--pids-limit={limits['pids']}",
        f"--memory={_positive_quantity(limits['memory'], suffixes=True)}",
        f"--cpus={_positive_quantity(limits['cpus'])}", f"--user={policy['uid']}",
        f"--name=reviewgate-{job_id}",
        "-v", f"{job['bundle']}:/candidate:ro",
    ]
    for tool in job.get("tools") or []:
        argv += ["-v", f"{tool}:{tool}:ro"]
    for mount in job.get("mounts") or []:
        suffix = ":ro" if mount.get("read_only", True) else ":rw"
        argv += ["-v", f"{mount['source']}:{mount['destination']}{suffix}"]
    argv += ["-v", f"{job['scratch']}:/job", policy["image"], entrypoints[job["kind"]]]
    argv += list(job.get("command") or [])
    return argv


def _cleanup(runtime, container_name):
    try:
        subprocess.run([runtime, "rm", "-f", container_name],
                       capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        pass


def _default_invoker(argv, stdin_bytes, timeout):
    """Run the runtime client with concurrent capped drains.

    Each stream is capped at STREAM_CAP while draining; overflow or
    timeout kills the whole process group. Output is never buffered
    unbounded in supervisor memory.
    """
    started = time.monotonic()
    kwargs = {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE,
              "stderr": subprocess.PIPE}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(argv, **kwargs)
    except (OSError, ValueError) as error:
        return {"exit_code": None, "stdout": b"", "stderr": b"",
                "seconds": time.monotonic() - started,
                "error": f"worker invocation failed: {error}"}
    overflow = threading.Event()
    buffers = {"stdout": bytearray(), "stderr": bytearray()}

    def drain(stream, name):
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                if len(buffers[name]) + len(chunk) > STREAM_CAP:
                    overflow.set()
                    break
                buffers[name] += chunk
        except (OSError, ValueError):
            pass

    def feed():
        try:
            if stdin_bytes:
                proc.stdin.write(stdin_bytes)
            proc.stdin.close()
        except (OSError, ValueError):
            pass

    threads = [threading.Thread(target=drain, args=(proc.stdout, "stdout"), daemon=True),
               threading.Thread(target=drain, args=(proc.stderr, "stderr"), daemon=True),
               threading.Thread(target=feed, daemon=True)]
    for thread in threads:
        thread.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
    if timed_out or overflow.is_set():
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                               capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
            else:
                import signal
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (OSError, subprocess.SubprocessError):
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            pass
    for thread in threads:
        thread.join(timeout=5)
    seconds = time.monotonic() - started
    if timed_out:
        return {"exit_code": None, "stdout": bytes(buffers["stdout"]),
                "stderr": bytes(buffers["stderr"]), "seconds": seconds, "error": "timeout"}
    if overflow.is_set():
        return {"exit_code": proc.returncode, "stdout": bytes(buffers["stdout"]),
                "stderr": bytes(buffers["stderr"]), "seconds": seconds,
                "error": "worker stream exceeds cap"}
    return {"exit_code": proc.returncode, "stdout": bytes(buffers["stdout"]),
            "stderr": bytes(buffers["stderr"]), "seconds": seconds, "error": None}


def _unavailable(job_id, error):
    return {"exit_code": None, "stdout": b"", "stderr": b"", "seconds": 0.0,
            "error": error, "artifacts": [], "job_id": job_id}


def _parse_frames(stdout):
    """Return (log_bytes, artifacts) or raise ValueError on protocol abuse."""
    logs, artifacts = [], []
    expected = 0
    seen_final = False
    for raw_line in stdout.splitlines():
        if seen_final:
            raise ValueError("worker frame after final")
        try:
            record = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("worker frame is not valid JSON") from error
        if not isinstance(record, dict):
            raise ValueError("worker frame is not an object")
        kind, seq, payload = record.get("kind"), record.get("seq"), record.get("payload", "")
        if kind not in FRAME_KINDS:
            raise ValueError(f"worker frame kind is not allowlisted: {kind!r}")
        if "artifact_kind" in record:
            _kind_value = record["artifact_kind"]
            if not isinstance(_kind_value, str) or _kind_value in ("log", "final") or not _ARTIFACT_KIND.fullmatch(_kind_value):
                raise ValueError("worker frame artifact kind is invalid")
        if type(seq) is not int or seq != expected:
            raise ValueError("worker frame sequence is repeated or out of order")
        if not isinstance(payload, str):
            raise ValueError("worker frame payload must be base64 text")
        try:
            data = base64.b64decode(payload, validate=True)
        except (binascii.Error, ValueError) as error:
            raise ValueError("worker frame payload is not valid base64") from error
        expected += 1
        if kind == "final":
            seen_final = True
        elif kind == "log":
            logs.append(data)
        else:
            artifact_kind = record.get("artifact_kind", "artifact")
            if not isinstance(artifact_kind, str) or artifact_kind in ("log", "final") or not _ARTIFACT_KIND.fullmatch(artifact_kind):
                raise ValueError("worker frame artifact kind is invalid")
            artifacts.append({"kind": artifact_kind, "seq": seq, "data": data})
    if not seen_final:
        raise ValueError("worker stream ended without a final frame")
    return b"".join(logs), artifacts


def execute(job, policy, invoker=None):
    """Run ``job`` inside the isolated worker; never fall back to the host.

    ``invoker(argv, stdin_bytes, timeout)`` is injectable for tests and must
    return a run_process-shaped dict. The result always carries
    ``artifacts`` (decoded artifact frames) in addition to
    exit_code/stdout/stderr/seconds/error.
    """
    job_id = job.get("id") if isinstance(job, dict) else None
    try:
        validate_policy(policy)
        _job_id, timeout = _validate_job(job)
    except ValueError as error:
        return _unavailable(job_id, f"worker policy invalid: {error}")
    short_id = job_id[:55] if isinstance(job_id, str) else job_id
    effective_job = dict(job, id=f"{short_id}-{uuid.uuid4().hex[:8]}")
    try:
        argv = build_argv(effective_job, policy)
    except ValueError as error:
        return _unavailable(job_id, f"worker policy invalid: {error}")
    container_name = f"reviewgate-{effective_job['id']}"
    runtime = Path(policy["runtime"])
    if not runtime.is_file():
        return _unavailable(job_id, "worker runtime unavailable")
    stdin_bytes = job.get("stdin") if isinstance(job.get("stdin"), (bytes, bytearray)) else b""
    started = time.monotonic()
    try:
        raw = (invoker or _default_invoker)(argv, bytes(stdin_bytes), timeout)
    except Exception as error:  # invoker failure stays an unavailable result
        if isinstance(error, KeyboardInterrupt):
            raise
        return _unavailable(job_id, f"worker invocation failed: {error}")
    finally:
        _cleanup(policy["runtime"], container_name)
    if not isinstance(raw, dict):
        return _unavailable(job_id, "worker invocation returned no result")
    stdout = raw.get("stdout") or b""
    stderr = raw.get("stderr") or b""
    if len(stdout) > STREAM_CAP or len(stderr) > STREAM_CAP:
        result = _unavailable(job_id, "worker stream exceeds cap")
        result["exit_code"] = raw.get("exit_code")
        return result
    result = {
        "exit_code": raw.get("exit_code"),
        "stdout": b"",
        "stderr": bytes(stderr),
        "seconds": raw.get("seconds") or (time.monotonic() - started),
        "error": raw.get("error"),
        "artifacts": [],
        "job_id": job_id,
    }
    if result["error"] is not None:
        result["stdout"] = bytes(stdout)
        return result
    try:
        logs, artifacts = _parse_frames(bytes(stdout))
    except ValueError as error:
        result["error"] = str(error)
        result["stdout"] = bytes(stdout)
        return result
    result["stdout"] = logs
    result["artifacts"] = artifacts
    return result


def policy_from_config(config):
    """Derive the worker policy from operator config; None when absent."""
    if not isinstance(config, dict):
        return None
    section = config.get("worker")
    if not isinstance(section, dict):
        return None
    v5 = config.get("v5") if isinstance(config.get("v5"), dict) else {}
    policy = {
        "runtime": section.get("runtime"),
        "image": section.get("image"),
        "network": section.get("network", "none"),
        "uid": section.get("uid"),
        "limits": section.get("limits"),
        "entrypoints": section.get("entrypoints") or dict(_DEFAULT_ENTRYPOINTS),
        "versions": section.get("versions") or {},
        "bundle": v5.get("bundle"),
        "database_tools": section.get("database_tools"),
        "schema_before": section.get("schema_before"),
        "schema_after": section.get("schema_after"),
        "migrations": section.get("migrations"),
        "roles": section.get("roles"),
        "harness": section.get("harness"),
        "project_ref": (section.get("project_ref") or config.get("project_ref")
                        or ((config.get("supabase") or {}).get("project_ref")
                            if isinstance(config.get("supabase"), dict) else None)),
    }
    return policy
