#!/usr/bin/env python3
"""Index finalized runs in an operator-owned SQLite history (V5 D5).

The history is derived data only: it projects verdicts, counts, model
usage and feedback dispositions (by fingerprint) from finalized runs.
It never grants trust, never rewrites review output, and stores no
source, secrets, raw logs or prompts. Indexing happens only after the
C1 final marker verifies, in a single transaction.

Stdlib only. Requires Python 3.11+.
"""

import argparse
import hashlib
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import run_guard
import store

SCHEMA_VERSION = 2
_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS meta (schema_version INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS runs ("
    "repo_id TEXT NOT NULL, report_sha256 TEXT NOT NULL, plan_id TEXT, "
    "verdict TEXT, completed_at TEXT, counts_json TEXT, usage_json TEXT, "
    "feedback_json TEXT, metrics_json TEXT, "
    "PRIMARY KEY (repo_id, report_sha256))",
)


def _connect(db):
    db = Path(db)
    db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db), timeout=1.0)
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_schema(conn):
    for statement in _SCHEMA:
        conn.execute(statement)
    rows = conn.execute("SELECT schema_version FROM meta").fetchall()
    columns = {row[1] for row in conn.execute("PRAGMA table_info(runs)").fetchall()}
    if "metrics_json" not in columns:
        conn.execute("ALTER TABLE runs ADD COLUMN metrics_json TEXT")
    if not rows:
        conn.execute("INSERT INTO meta (schema_version) VALUES (?)", (SCHEMA_VERSION,))
    elif len(rows) == 1 and rows[0][0] == 1:
        conn.execute("UPDATE meta SET schema_version = ?", (SCHEMA_VERSION,))
    elif len(rows) != 1 or rows[0][0] != SCHEMA_VERSION:
        raise ValueError(f"unsupported history schema version: {[r[0] for r in rows]}")


def _parse_time(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _run_metrics(report, state, completed_at):
    findings = report.get("findings") if isinstance(report.get("findings"), list) else []
    fingerprints = []
    states = {"confirmed": 0, "refuted": 0, "resolved": 0}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        fingerprint = finding.get("fingerprint")
        state_value = finding.get("state")
        if isinstance(fingerprint, str) and fingerprint.strip():
            fingerprints.append(fingerprint.strip())
        if state_value in states:
            states[state_value] += 1
    dispositions = {"supported": 0, "disputed": 0, "unresolved": 0}
    checks = report.get("checks") if isinstance(report.get("checks"), list) else []
    for check in checks:
        if not isinstance(check, dict) or check.get("id") not in ("v5-challenge", check.get("check_id")):
            continue
        status = check.get("status")
        if status == "PASS":
            dispositions["supported"] += 1
        elif status == "FAIL":
            dispositions["disputed"] += 1
        elif status == "INCOMPLETE":
            dispositions["unresolved"] += 1
    cost = None
    for source in (report, state):
        candidate = source.get("cost_usd") if isinstance(source, dict) else None
        if type(candidate) in (int, float) and candidate >= 0 and candidate == candidate:
            cost = float(candidate)
            break
    started = _parse_time(state.get("started_at") or report.get("started_at"))
    finished = _parse_time(completed_at)
    seconds = None
    if started is not None and finished is not None:
        seconds = max(0.0, (finished - started).total_seconds())
    confirmed = states["confirmed"]
    refuted = states["refuted"]
    terminal = confirmed + refuted
    return {
        "fingerprints": sorted(set(fingerprints)),
        "finding_states": states,
        "challenge_dispositions": dispositions,
        "measured_cost_usd": cost,
        "confirmed_defects": confirmed,
        "cost_per_confirmed_defect": (cost / confirmed) if cost is not None and confirmed > 0 else None,
        "time_to_final_verdict_seconds": seconds,
        "adjudicated_refuted": refuted,
        "adjudication_overturn_rate": (refuted / terminal) if terminal > 0 else None,
    }


def _load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def index_run(db, run_dir, repo_id=None):
    """Index one finalized run; idempotent upsert by (repo_id, report sha)."""
    run_dir = Path(run_dir)
    _db_path = Path(db)
    if _db_path.resolve().is_relative_to(run_dir.resolve()):
        raise ValueError("--db must be outside the run directory")
    marker = run_guard.require_final(run_dir)
    plan = _load_json(run_dir / "plan.json")
    state = _load_json(run_dir / "state.json")
    if not isinstance(plan, dict) or not isinstance(state, dict):
        raise ValueError("execution manifest mismatch")
    try:
        _recomputed = store.execution_manifest(plan, state)
    except (AttributeError, KeyError, TypeError) as error:
        raise ValueError("execution manifest mismatch") from error
    if _recomputed != state.get("execution_manifest"):
        raise ValueError("execution manifest mismatch")
    report_bytes = (run_dir / "report.json").read_bytes()
    report_sha = hashlib.sha256(report_bytes).hexdigest()
    if report_sha != marker.get("report_sha256"):
        raise ValueError("report_sha256 mismatch")
    report = json.loads(report_bytes.decode("utf-8"))
    if not isinstance(report, dict):
        raise ValueError("report must be an object")
    _plan_id = report.get("plan_id")
    _verdict = report.get("verdict")
    if not isinstance(_plan_id, str) or not _plan_id.strip() or not isinstance(_verdict, str) or not _verdict.strip():
        raise ValueError("report plan_id and verdict must be non-empty strings")
    if isinstance(plan, dict) and _plan_id != plan.get("plan_id"):
        raise ValueError("report plan_id does not match plan")
    if repo_id is not None and (not isinstance(repo_id, str) or not repo_id.strip()):
        raise ValueError("repo_id must be a non-empty string")
    _param_repo = repo_id.strip() if isinstance(repo_id, str) else None
    _state_repo = state.get("repo_id")
    _state_repo = _state_repo.strip() if isinstance(_state_repo, str) and _state_repo.strip() else None
    if _param_repo and _state_repo and _param_repo != _state_repo:
        raise ValueError("repo_id does not match state repo_id")
    resolved_repo = _param_repo or _state_repo
    if not resolved_repo:
        raise ValueError("repo_id required")
    final_path = run_dir / run_guard.FINAL_NAME
    try:
        completed_at = datetime.fromtimestamp(
            final_path.stat().st_mtime, tz=timezone.utc).isoformat()
    except OSError:
        completed_at = datetime.now(timezone.utc).isoformat()
    findings = report.get("findings") if isinstance(report.get("findings"), list) else []
    _checks = report.get("checks")
    _reviews = report.get("reviews")
    if _checks is not None and not isinstance(_checks, list):
        raise ValueError("report checks must be a list")
    if _reviews is not None and not isinstance(_reviews, list):
        raise ValueError("report reviews must be a list")
    counts = {
        "findings": len(findings),
        "checks": len(_checks or []),
        "reviews": len(_reviews or []),
    }
    feedback = {}
    for finding in findings:
        if isinstance(finding, dict):
            fingerprint = finding.get("fingerprint")
            state_value = finding.get("state")
            if isinstance(fingerprint, str) and fingerprint.strip() and state_value in ("confirmed", "refuted", "resolved"):
                feedback[fingerprint.strip()] = state_value
    usage = {}
    steps = state.get("steps") if isinstance(state, dict) else None
    if isinstance(steps, dict):
        for step in steps.values():
            if isinstance(step, dict):
                tool = step.get("tool")
                if isinstance(tool, str) and tool.strip():
                    tool = tool.strip()
                    usage[tool] = usage.get(tool, 0) + 1
    metrics = _run_metrics(report, state, completed_at)
    conn = _connect(db)
    try:
        conn.execute("BEGIN IMMEDIATE")
        _ensure_schema(conn)
        conn.execute(
            "INSERT INTO runs (repo_id, report_sha256, plan_id, verdict, completed_at,"
            " counts_json, usage_json, feedback_json, metrics_json)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(repo_id, report_sha256) DO UPDATE SET"
            " plan_id=excluded.plan_id, verdict=excluded.verdict,"
            " completed_at=excluded.completed_at, counts_json=excluded.counts_json,"
            " usage_json=excluded.usage_json, feedback_json=excluded.feedback_json,"
            " metrics_json=excluded.metrics_json",
            (resolved_repo, report_sha, _plan_id, _verdict,
             completed_at, json.dumps(counts, sort_keys=True),
             json.dumps(usage, sort_keys=True), json.dumps(feedback, sort_keys=True),
             json.dumps(metrics, sort_keys=True)))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def recent(db, repo_id, limit=20):
    """Return recently indexed runs for ``repo_id``, newest first."""
    db = Path(db)
    if not db.is_file():
        return []
    conn = _connect(db)
    try:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='runs'").fetchone():
            return []
        _meta_rows = conn.execute("SELECT schema_version FROM meta").fetchall()
        if len(_meta_rows) != 1 or _meta_rows[0][0] != SCHEMA_VERSION:
            raise ValueError(f"unsupported history schema version: {[row[0] for row in _meta_rows]}")
        rows = conn.execute(
            "SELECT repo_id, report_sha256, plan_id, verdict, completed_at,"
            " counts_json, usage_json, feedback_json, metrics_json FROM runs"
            " WHERE repo_id = ? ORDER BY completed_at DESC, report_sha256 DESC LIMIT ?",
            (repo_id, max(0, int(limit)))).fetchall()
        result = []
        for row in rows:
            result.append({
                "repo_id": row["repo_id"],
                "report_sha256": row["report_sha256"],
                "plan_id": row["plan_id"],
                "verdict": row["verdict"],
                "completed_at": row["completed_at"],
                "counts": json.loads(row["counts_json"] or "{}"),
                "usage": json.loads(row["usage_json"] or "{}"),
                "feedback": json.loads(row["feedback_json"] or "{}"),
                "metrics": json.loads(row["metrics_json"] or "{}"),
            })
        return result
    finally:
        conn.close()


def metrics_summary(db, repo_id):
    """Aggregate derived reviewer/feedback metrics; unknown values stay null."""
    rows = recent(db, repo_id, limit=1_000_000)
    if not rows:
        return {"runs": 0, "repeated_false_positives": 0, "finding_recurrence": 0,
                "reviewer_agreement": None, "adjudication_overturn_rate": None,
                "review_cost_per_confirmed_defect": None,
                "time_to_final_verdict_seconds": None,
                "missed_defect_classes": None}
    refuted_counts = {}
    occurrence = {}
    dispositions = {"supported": 0, "disputed": 0, "unresolved": 0}
    confirmed = refuted = 0
    costs = []
    durations = []
    for row in rows:
        metrics = row.get("metrics") or {}
        for fingerprint in metrics.get("fingerprints") or []:
            occurrence[fingerprint] = occurrence.get(fingerprint, 0) + 1
        states = metrics.get("finding_states") or {}
        for fingerprint, state_value in (row.get("feedback") or {}).items():
            if state_value == "refuted":
                refuted_counts[fingerprint] = refuted_counts.get(fingerprint, 0) + 1
        confirmed += int(states.get("confirmed") or 0)
        refuted += int(states.get("refuted") or 0)
        for key in dispositions:
            dispositions[key] += int((metrics.get("challenge_dispositions") or {}).get(key) or 0)
        cost = metrics.get("measured_cost_usd")
        if type(cost) in (int, float) and cost >= 0:
            costs.append(float(cost))
        seconds = metrics.get("time_to_final_verdict_seconds")
        if type(seconds) in (int, float) and seconds >= 0:
            durations.append(float(seconds))
    total_dispositions = sum(dispositions.values())
    terminal = confirmed + refuted
    return {
        "runs": len(rows),
        "repeated_false_positives": sum(1 for count in refuted_counts.values() if count >= 2),
        "finding_recurrence": sum(1 for count in occurrence.values() if count >= 2),
        "reviewer_agreement": (dispositions["supported"] / total_dispositions
                               if total_dispositions else None),
        "challenge_dispositions": dispositions,
        "adjudication_overturn_rate": (refuted / terminal if terminal else None),
        "review_cost_per_confirmed_defect": (sum(costs) / confirmed
                                             if costs and len(costs) == len(rows) and confirmed else None),
        "time_to_final_verdict_seconds": (sum(durations) / len(durations)
                                          if durations else None),
        "missed_defect_classes": None,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Index finalized review runs (derived history only).")
    parser.add_argument("--db", required=True, help="path to the operator history database")
    parser.add_argument("--repo-id", required=True, help="operator repo identifier")
    parser.add_argument("--index-run", help="finalized run directory to index before listing")
    parser.add_argument("--limit", type=int, default=20)
    args = parser.parse_args(argv)
    try:
        if args.index_run:
            index_run(args.db, args.index_run, args.repo_id)
        print(json.dumps(recent(args.db, args.repo_id.strip() if isinstance(args.repo_id, str) else args.repo_id, args.limit), indent=2, sort_keys=True))
    except (ValueError, OSError, sqlite3.Error, json.JSONDecodeError) as error:
        print(f"history: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
