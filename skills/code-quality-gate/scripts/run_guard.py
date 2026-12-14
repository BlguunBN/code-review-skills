#!/usr/bin/env python3
"""Run-directory serialization and finalization marker (V5 C1).

One writer at a time per run directory, enforced with an OS-level lock on
``.reviewgate.lock`` inside the run directory. The lock is held by the
supervising process across a whole CLI dispatch; the operating system
releases it when the holder dies, so an interrupted run never leaves a
stale lock that blocks recovery.

After a successful assembly, ``final.json`` records the SHA-256 of
``plan.json``, ``report.json``, and the canonical ``execution_manifest``
from ``state.json``. Mutating commands invalidate the marker before they
touch the run, and the attester refuses to sign a run whose marker is
absent or mismatched, so a plain re-plan or an interrupted run cannot
resurrect a PASS from a stale report.

The run directory must be an external operator-owned directory: a
symlinked, junctioned, or reparse-point run root is refused. Ancestors
above the chosen root are the operator's filesystem choice (system temp
directories may legitimately traverse links) and are not inspected.

The marker is tamper-evidence against cooperative or stale writers, not
authentication: anyone with write access to the run directory can
republish a coherent marker. Authenticity remains the attester's
parser-backed recomputation plus the provenance HMAC.
"""

import hashlib
import json
import os
from pathlib import Path
import tempfile

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
try:
    import msvcrt
except ImportError:  # POSIX
    msvcrt = None

LOCK_NAME = ".reviewgate.lock"
FINAL_NAME = "final.json"
_REPARSE_POINT = 0x400


def _is_link(path):
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        if is_junction is not None and is_junction():
            return True
        attributes = os.lstat(path).st_file_attributes  # Windows-only attribute
        return bool(attributes & _REPARSE_POINT)
    except (OSError, AttributeError):
        return False


def _refuse_linked_run_root(run_dir):
    absolute = Path(os.path.abspath(run_dir))
    if absolute.exists() and _is_link(absolute):
        raise ValueError(f"run directory is a link or reparse point: {absolute}")


def _acquire(fd):
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    else:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)


def _release(fd):
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
        else:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    except OSError:
        pass


class exclusive:
    """Context manager holding the run-directory OS lock (non-blocking).

    Raises ValueError when the run directory is already locked by another
    process (or by an outer ``exclusive`` block in this process).
    """

    def __init__(self, run_dir):
        self.run_dir = Path(run_dir)
        self._fd = None

    def __enter__(self):
        run_dir = self.run_dir
        _refuse_linked_run_root(run_dir)
        run_dir.mkdir(parents=True, exist_ok=True)
        _refuse_linked_run_root(run_dir)
        lock_path = run_dir / LOCK_NAME
        if lock_path.exists() and _is_link(lock_path):
            raise ValueError(f"lock file is a link or reparse point: {lock_path}")
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            _acquire(fd)
        except OSError as error:
            os.close(fd)
            raise ValueError(f"run directory is locked by another process: {run_dir}") from error
        self._fd = fd
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._fd is not None:
            _release(self._fd)
            os.close(self._fd)
            self._fd = None
        return False


def _sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _manifest_sha256(state):
    # Bind every state field the attester trusts: the execution manifest,
    # config_source (explicit-config gate), and per-step schema-identity
    # fields (database identity gate). Other state is advisory only.
    if not isinstance(state, dict):
        raise ValueError("state.json is not a JSON object")
    steps = state.get("steps") if isinstance(state.get("steps"), dict) else {}
    schema = {key: [step.get("schema_identity_sha256"), step.get("expected_schema_sha256"),
                    step.get("schema_identity_mismatch")]
              for key, step in steps.items() if isinstance(step, dict)}
    bound = {"execution_manifest": state.get("execution_manifest"),
             "config_source": state.get("config_source"),
             "schema_identity": schema}
    canonical = json.dumps(bound, sort_keys=True,
                           separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _atomic_write_json(path, payload):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def publish_final(run_dir, state=None):
    """Record plan/report/manifest digests after a successful assembly."""
    run_dir = Path(run_dir)
    if state is None:
        state = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
    plan = json.loads((run_dir / "plan.json").read_text(encoding="utf-8"))
    marker = {
        "version": 1,
        "plan_id": plan.get("plan_id"),
        "snapshot_id": plan.get("snapshot_id"),
        "plan_sha256": _sha256_file(run_dir / "plan.json"),
        "report_sha256": _sha256_file(run_dir / "report.json"),
        "manifest_sha256": _manifest_sha256(state),
    }
    _atomic_write_json(run_dir / FINAL_NAME, marker)
    return marker


def invalidate_final(run_dir):
    try:
        (Path(run_dir) / FINAL_NAME).unlink()
    except FileNotFoundError:
        pass


def require_final(run_dir):
    """Raise ValueError unless final.json matches the current files."""
    run_dir = Path(run_dir)
    marker_path = run_dir / FINAL_NAME
    if not marker_path.is_file():
        raise ValueError(f"run is not finalized (no {FINAL_NAME}); assemble before attesting")
    try:
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        plan = json.loads((run_dir / "plan.json").read_text(encoding="utf-8"))
        state = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
        current = {
            "plan_sha256": _sha256_file(run_dir / "plan.json"),
            "report_sha256": _sha256_file(run_dir / "report.json"),
            "manifest_sha256": _manifest_sha256(state),
        }
    except (OSError, ValueError, AttributeError, TypeError) as error:
        raise ValueError(f"run finalization cannot be verified: {error}") from error
    if not isinstance(marker, dict):
        raise ValueError("finalization marker is malformed")
    for field, digest in current.items():
        if marker.get(field) != digest:
            raise ValueError(f"finalization marker mismatch for {field}; run changed after assembly")
    if marker.get("plan_id") != plan.get("plan_id") or marker.get("snapshot_id") != plan.get("snapshot_id"):
        raise ValueError("finalization marker plan/snapshot mismatch")
    return marker
