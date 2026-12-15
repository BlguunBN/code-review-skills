#!/usr/bin/env python3
"""Operator-side trusted evidence producer.

Run by an operator who is separate from the implementation agent. Verifies
that every declared execution artifact exists under the run directory with a
matching SHA-256, recomputes the finding inventory for parser-backed tools
(including occurrences) from the raw bytes, and only then signs the report.

Executions whose tool has no parser (for example supabase db lint or custom
operator commands) are NOT silently attested. The operator must name them
explicitly with --accept-unvalidated <reference>. Every attested reference
is recorded; nothing is attested by omission.

Optionally adds a provenance HMAC over the attestation body when
--require-provenance is given and the key is supplied through an environment
variable. The verifier recomputes it with --require-attestation-hmac.
"""
import argparse
import hashlib
import hmac
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("review_gate_cli", HERE / "review.py")
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)

SEVERITY_RANK = review.SEVERITY_ORDER

import db_evidence
import receipts
import routing
import store


def fail(message):
    print(f"attest: {message}", file=sys.stderr)
    raise SystemExit(2)


def confined_artifact(run_dir, reference):
    path = (run_dir / reference).resolve()
    if run_dir.resolve() not in path.parents:
        fail(f"artifact {reference} escapes the run directory")
    return path


def inventory_for(tool, raw_bytes, repo):
    parser = review.PARSERS.get(tool)
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        fail(f"{tool} artifact is not valid JSON ({error})")
    try:
        return parser(data, repo), data
    except ValueError as error:
        fail(f"{tool} artifact failed schema validation ({error})")


def occurrence_set(finding):
    return {(item.get("line"), item.get("source"), item.get("native_id") or "")
            for item in finding.get("occurrences", [])}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--run-dir")
    known, _unknown = pre.parse_known_args(argv)
    if known.run_dir:
        if not Path(known.run_dir).is_dir():
            fail(f"run directory does not exist: {known.run_dir}")
        import run_guard
        try:
            with run_guard.exclusive(Path(known.run_dir)):
                return _main(argv)
        except (ValueError, OSError) as error:
            fail(str(error))
    return _main(argv)


def _main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", help="review report JSON to attest")
    parser.add_argument("--run-dir", required=True, help="run directory holding plan.json and raw artifacts")
    parser.add_argument("--repo", default=".", help="repository the executions ran against")
    parser.add_argument("--registry", help="optional finding registry JSON bound into the attestation")
    parser.add_argument("--issuer", required=True, help="operator identity recorded in the attestation")
    parser.add_argument("--output", help="attestation output path (default stdout)")
    parser.add_argument("--accept-unvalidated", action="append", default=[],
                        metavar="REFERENCE",
                        help="execution reference whose tool has no parser; attested on operator trust")
    parser.add_argument("--accept-state", action="append", default=[],
                        metavar="FINGERPRINT",
                        help="finding fingerprint whose triaged state (resolved/refuted/confirmed) the operator accepts")
    parser.add_argument("--accept-occurrence-state", action="append", default=[],
                        metavar="FP:SOURCE:LINE:STATE",
                        help="occurrence disposition approval FP:SOURCE:LINE:STATE (or FP:NATIVE_ID:STATE)")
    parser.add_argument("--require-explicit-config", action="store_true",
                        help="fail unless state recorded an explicit operator --config")
    parser.add_argument("--allow-candidate-config", action="store_true",
                        help="operator override for --require-explicit-config; audited via --override-log")
    parser.add_argument("--require-schema-identity", action="store_true",
                        help="require a verified schema identity for database-policy-tests executions")
    parser.add_argument("--require-provenance", action="store_true",
                        help="add provenance_hmac using the key from --provenance-key-env")
    parser.add_argument("--provenance-key-env", default="GATE_ATTESTATION_KEY",
                        help="environment variable holding the provenance HMAC key")
    parser.add_argument("--trusted-reviewers",
                        help="JSON file mapping reviewer identity to required execution tool")
    parser.add_argument("--override-log",
                        help="append-only JSONL audit log for operator overrides")
    args = parser.parse_args(argv)

    run_dir = Path(args.run_dir).resolve()
    repo = Path(args.repo).resolve()
    report_path = Path(args.report).resolve()
    if report_path.name != "report.json" or report_path.parent != run_dir:
        fail("report must be report.json inside the run directory")
    report_bytes = report_path.read_bytes()
    try:
        report = json.loads(report_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        fail(f"report is not valid JSON ({error})")
    plan_path = run_dir / "plan.json"
    if not plan_path.is_file():
        fail("run directory has no plan.json")
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    if report.get("plan_id") != plan["plan_id"] or report.get("snapshot_id") != plan["snapshot_id"]:
        fail("report plan_id/snapshot_id do not match plan.json")

    import run_guard
    try:
        run_guard.require_final(run_dir)
    except (ValueError, OSError) as error:
        fail(str(error))

    receipt_refs = set()
    try:
        state_doc = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
    except (ValueError, OSError, UnicodeDecodeError) as error:
        fail(f"state.json is not readable ({error})")
    steps = state_doc.get("steps") if isinstance(state_doc, dict) else None
    manifest_doc = state_doc.get("execution_manifest") if isinstance(state_doc, dict) else None
    rec_by_reference = {}
    step_id_by_reference = {}
    proof_artifacts = {}
    if isinstance(steps, dict):
        for step_id, step in steps.items():
            if not isinstance(step, dict):
                continue
            data = step.get("data")
            rec = step.get("receipt") or (data.get("receipt") if isinstance(data, dict) else None)
            if not rec:
                continue
            if not isinstance(rec, dict):
                fail("step receipt record is malformed")
            reference = rec.get("reference")
            rec_by_reference[reference] = rec
            step_id_by_reference[reference] = step_id
    bound = {}
    if isinstance(manifest_doc, dict):
        for entry_id, entry in manifest_doc.items():
            if isinstance(entry, dict) and entry.get("receipt_sha256"):
                bound[entry.get("receipt_reference")] = (entry_id, entry)
    for reference in rec_by_reference:
        if reference not in bound:
            fail(f"step receipt record {reference} is not bound by the execution manifest")
    for reference, (entry_id, entry) in bound.items():
        rec = rec_by_reference.get(reference)
        if rec is None:
            fail(f"receipt-bound execution {entry_id} lacks a step receipt record")
        job_id = rec.get("job_id")
        if not job_id or reference != f"raw/jobs/{job_id}/receipt.json":
            fail(f"step receipt reference is malformed: {reference}")
        if rec.get("sha256") != entry.get("receipt_sha256"):
            fail(f"receipt-bound execution {entry_id} record digest does not match the execution manifest")
        try:
            doc_bytes = confined_artifact(run_dir, reference).read_bytes()
            doc = json.loads(doc_bytes.decode("utf-8"))
        except (ValueError, OSError, UnicodeDecodeError) as error:
            fail(f"receipt verification failed: {error}")
        if hashlib.sha256(doc_bytes).hexdigest() != entry.get("receipt_sha256"):
            fail(f"receipt-bound execution {entry_id} digest does not match the execution manifest")
        expected = {"plan_id": plan["plan_id"], "snapshot_id": plan["snapshot_id"], "job_id": job_id}
        for entry_key, doc_key in (("tool", "tool"), ("tool_version", "tool_version"),
                                   ("config_sha256", "config_sha256"),
                                   ("receipt_config_sha256", "config_sha256"),
                                   ("receipt_policy_id", "policy_id"),
                                   ("receipt_image", "image"),
                                   ("receipt_context_sha256", "context_sha256")):
            if entry.get(entry_key) is not None:
                expected[doc_key] = entry[entry_key]
        try:
            receipts.verify_receipt(run_dir, doc, expected)
        except (ValueError, OSError, KeyError, TypeError) as error:
            fail(f"receipt verification failed: {error}")
        receipt_refs.update((reference, entry_id, f"{entry.get('tool')}/{entry_id}",
                             step_id_by_reference.get(reference)))
        for artifact in doc.get("artifacts", []) if isinstance(doc, dict) else []:
            if isinstance(artifact, dict) and artifact.get("reference"):
                receipt_refs.add(artifact["reference"])
                if artifact.get("kind") == "database-proof":
                    if job_id in proof_artifacts:
                        fail("multiple database-proof artifacts in receipt")
                    proof_artifacts[job_id] = (artifact["reference"], artifact.get("sha256"))
    receipt_refs.discard(None)
    db_verified_refs = set()

    db_by_step = {}
    if isinstance(steps, dict):
        for step_id, _step in steps.items():
            if not isinstance(_step, dict):
                continue
            _data = _step.get("data") if isinstance(_step.get("data"), dict) else _step
            if _data.get("database_proof_sha256"):
                db_by_step[step_id] = _data
    if isinstance(manifest_doc, dict):
        for entry_id, entry in manifest_doc.items():
            if not isinstance(entry, dict) or not entry.get("database_proof_sha256"):
                continue
            data = db_by_step.get(entry_id)
            if data is None:
                fail(f"database-bound execution {entry_id} lacks a database proof record")
            match = re.match(r"^raw/jobs/([^/]+)/receipt\.json$", entry.get("receipt_reference") or "")
            job_id = match.group(1) if match else None
            artifact = proof_artifacts.get(job_id) if job_id else None
            if artifact is None:
                fail(f"database-bound execution {entry_id} lacks a receipt database-proof artifact")
            if data.get("database_proof_reference") != artifact[0]:
                fail(f"database-bound execution {entry_id} proof reference does not match its receipt")
            try:
                proof_bytes = confined_artifact(run_dir, data["database_proof_reference"]).read_bytes()
                proof = json.loads(proof_bytes.decode("utf-8"))
                expected = data.get("database_expected")
                if not isinstance(expected, dict):
                    fail(f"database-bound execution {entry_id} lacks a database proof record")
                expected_sha = hashlib.sha256(json.dumps(expected, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
                proof_sha = hashlib.sha256(proof_bytes).hexdigest()
                if proof_sha != artifact[1] or proof_sha != entry["database_proof_sha256"] or expected_sha != entry.get("database_expected_sha256"):
                    fail(f"database-bound execution {entry_id} proof digest does not match the execution manifest")
                db_evidence.verify_database(proof, expected)
            except db_evidence.ProofError as error:
                if error.kind not in ("unauthorized", "misdeclared"):
                    fail(f"database proof verification failed: {error}")
                _refs = (entry_id, f"{entry_id}/run-1", f"{entry.get('tool')}/{entry_id}")
                _checks = report.get("checks", []) if isinstance(report, dict) else []
                _rule = ("database-policy-unauthorized-access" if error.kind == "unauthorized"
                         else "database-policy-access-denied")
                _expected_fp = review.gate.finding_id(
                    {"rule": _rule, "path": "supabase/migrations", "symbol": error.assertion})
                _report_fps = ({item.get("fingerprint") for item in report.get("findings", [])
                                if isinstance(item, dict)} if isinstance(report, dict) else set())

                def _db_outcome_ok(check):
                    if not isinstance(check, dict) or not isinstance(check.get("execution"), dict):
                        return False
                    ex = check["execution"]
                    if ex.get("tool") != entry.get("tool") or ex.get("reference") not in _refs:
                        return False
                    if ex.get("outcome") == "failed":
                        return True
                    if ex.get("outcome") != "findings":
                        return False
                    _finding = next((item for item in report.get("findings", [])
                                     if isinstance(item, dict) and item.get("fingerprint") == _expected_fp), None)
                    return (_finding is not None and _finding.get("state") == "confirmed"
                            and _finding.get("severity") == "high" and _finding.get("category") == "security"
                            and _finding.get("blocking") is True
                            and _expected_fp in (check.get("finding_refs") or []))

                if not any(_db_outcome_ok(c) for c in _checks):
                    fail(f"database proof verification failed: {error}")
            except (ValueError, OSError, KeyError, TypeError, UnicodeDecodeError) as error:
                fail(f"database proof verification failed: {error}")
            db_verified_refs.update((entry_id, f"{entry_id}/run-1", f"{entry.get('tool')}/{entry_id}"))

    findings = {item["fingerprint"]: item for item in report.get("findings", [])}
    accepted = set(args.accept_unvalidated)
    if accepted & receipt_refs:
        fail("--accept-unvalidated does not apply to receipt-bound V5 executions")
    def _reserved_segment(value):
        return isinstance(value, str) and any(
            segment.strip().lower() in routing.RESERVED_CHECKS
            for segment in value.split("/"))
    if any(_reserved_segment(ref) for ref in accepted):
        fail("--accept-unvalidated does not apply to reserved V5 checks")
    accept_state = set(args.accept_state)
    accept_occurrence = list(args.accept_occurrence_state)
    remaining_occurrence_accepts = list(accept_occurrence)
    matched_occurrences = set()
    trusted_reviewers = None
    if args.trusted_reviewers:
        trusted_reviewers = json.loads(Path(args.trusted_reviewers).read_text(encoding="utf-8"))
        if not isinstance(trusted_reviewers, dict):
            fail("--trusted-reviewers file must be a JSON object mapping reviewer to tool")
    verified = []
    for section in ("checks", "reviews"):
        for entry in report.get(section, []):
            execution = entry.get("execution")
            if section == "reviews" and trusted_reviewers is not None:
                reviewer = entry.get("reviewer")
                if reviewer not in trusted_reviewers:
                    fail(f"reviewer {reviewer} is not in the trusted reviewer map")
                if not execution or execution.get("tool") != trusted_reviewers[reviewer]:
                    fail(f"reviewer {reviewer} execution tool does not match the trusted reviewer map")
            if entry.get("id") in routing.RESERVED_CHECKS:
                _rid = entry.get("id")
                try:
                    if store.execution_manifest(plan, state_doc) != manifest_doc:
                        fail(f"reserved check {_rid} execution manifest mismatch")
                except SystemExit:
                    raise
                except Exception:
                    fail(f"reserved check {_rid} execution manifest mismatch")
                try:
                    store.verify_context_packet(run_dir, state_doc, plan)
                except SystemExit:
                    raise
                except Exception:
                    fail(f"reserved check {_rid} context packet verification failed")
                _expected = store.evaluate_v5(plan, state_doc, run_dir).get(_rid)
                _exec = entry.get("execution")
                if (not _expected or entry.get("status") != _expected.get("status")
                        or _exec != _expected.get("execution")
                        or not isinstance(_exec, dict)
                        or not isinstance(_exec.get("reference"), str) or not _exec.get("reference")):
                    fail(f"reserved check {_rid} attestation mismatch")
                verified.append(_exec["reference"])
                continue
            if not execution:
                continue
            reference = execution["reference"]
            tool = execution.get("tool")
            tool_parser = review.PARSERS.get(tool)
            check_id = entry.get("id") or (f"review:{entry.get('reviewer')}" if section == "reviews" else None)
            if isinstance(check_id, str) and check_id in routing.RESERVED_CHECKS:
                fail(f"reserved check {check_id} cannot be attested as a generic execution")
            if isinstance(reference, str) and any(
                    segment.strip().lower() in routing.RESERVED_CHECKS
                    for segment in reference.split("/")):
                fail(f"reserved check reference {reference} cannot be attested as a generic execution")
            mapped = review.CHECK_TO_TOOL.get(check_id) if check_id else None
            mapped_parser = review.PARSERS.get(mapped) if mapped else None
            parser_backed = bool(tool_parser or mapped_parser)
            if parser_backed and reference in accepted:
                fail(f"{reference} is parser-backed; --accept-unvalidated does not apply to it")
            if parser_backed:
                for artifact in execution.get("artifacts", []):
                    path = confined_artifact(run_dir, artifact["reference"])
                    if not path.is_file():
                        fail(f"{reference} artifact {artifact['reference']} is missing")
                    if hashlib.sha256(path.read_bytes()).hexdigest() != artifact["sha256"]:
                        fail(f"{reference} artifact {artifact['reference']} hash mismatch")
                if execution.get("outcome") == "error":
                    if not execution.get("artifacts"):
                        fail(f"{reference} has no artifacts to bind its execution")
                    if entry.get("finding_refs"):
                        fail(f"{reference} error-outcome execution carries finding references")
                    print(f"attest: NOTE {reference} attested as a failed execution without inventory "
                          f"(outcome error)", file=sys.stderr)
                else:
                    if tool_parser is None or (mapped and mapped != tool):
                        fail(f"{reference} maps to parser-backed tool {mapped or tool} but execution tool is {tool}")
                    if tool != "review-v5" and review.version_compatible(tool, execution.get("tool_version")) is not True:
                        fail(f"{reference} tool version {execution.get('tool_version')} is outside the supported range")
                    json_artifacts = [item for item in execution.get("artifacts", [])
                                      if item["reference"].endswith(".json")]
                    if not json_artifacts:
                        fail(f"{reference} has no JSON artifact to recompute its inventory from")
                    raw_findings = []
                    raw_datas = []
                    for artifact in json_artifacts:
                        path = confined_artifact(run_dir, artifact["reference"])
                        parsed, data = inventory_for(tool, path.read_bytes(), repo)
                        raw_findings.extend(parsed)
                        raw_datas.append(data)
                    recomputed = {item["fingerprint"]: item for item in review.dedupe(raw_findings)}
                    recorded_refs = set(entry.get("finding_refs", []))
                    if set(recomputed) != recorded_refs:
                        fail(f"{reference} recorded finding_refs do not match the recomputed inventory")
                    for fingerprint in recorded_refs:
                        if fingerprint not in findings:
                            fail(f"{reference} finding {fingerprint} is missing from the report")
                        expected = recomputed[fingerprint]
                        recorded = findings[fingerprint]
                        if recorded.get("severity") != expected["severity"] or recorded.get("category") != expected["category"]:
                            fail(f"{reference} finding {fingerprint} severity/category differ from raw evidence")
                        if occurrence_set(recorded) != occurrence_set(expected):
                            fail(f"{reference} finding {fingerprint} occurrences differ from raw evidence")
                        for occurrence in recorded.get("occurrences", []):
                            occ_state = occurrence.get("state")
                            if occ_state and occ_state != "unverified":
                                key = f"{fingerprint}:{occurrence.get('source')}:{occurrence.get('line')}:{occ_state}"
                                native_id = occurrence.get("native_id") or ""
                                native_key = f"{fingerprint}:{native_id}:{occ_state}" if native_id else None
                                consumed = None
                                for candidate in (key, native_key):
                                    if candidate and candidate in remaining_occurrence_accepts:
                                        remaining_occurrence_accepts.remove(candidate)
                                        consumed = candidate
                                        break
                                if consumed:
                                    matched_occurrences.add(consumed)
                                else:
                                    fail(f"{reference} finding {fingerprint} occurrence "
                                         f"{occurrence.get('source')}:{occurrence.get('line')} state differs from raw "
                                         f"evidence; pass --accept-occurrence-state {key} only on operator trust")
                        if recorded.get("state") != expected["state"] and fingerprint not in accept_state:
                            fail(f"{reference} finding {fingerprint} state differs from raw evidence; "
                                 f"pass --accept-state {fingerprint} only on operator trust")
                        if fingerprint not in accept_state and recorded.get("blocking") != review.gate.blocking(recorded):
                            fail(f"{reference} finding {fingerprint} blocking flag differs from policy")
                    if section == "reviews":
                        evidence_paths = set()
                        for data in raw_datas:
                            evidence_paths.update(review.extract_coverage_paths(data, repo))
                        evidence_paths &= set(plan.get("paths", []))
                        reported_paths = {item.get("path") for item in entry.get("coverage", [])}
                        if not reported_paths <= evidence_paths:
                            fail(f"{reference} reported coverage exceeds paths present in tool evidence")
                        evidence_pairs = set()
                        for data in raw_datas:
                            for record in review.extract_coverage_records(data, repo):
                                if record["status"] == "reviewed":
                                    evidence_pairs.add((record["boundary"], record["path"]))
                        reported_pairs = {(boundary, item.get("path"))
                                          for item in entry.get("coverage", [])
                                          for boundary in item.get("boundaries", [])}
                        if reported_pairs and not reported_pairs <= evidence_pairs:
                            fail(f"{reference} reported boundary coverage exceeds coverage records in tool evidence")
            elif reference in accepted or reference in db_verified_refs:
                if reference in db_verified_refs and reference not in accepted:
                    if not execution.get("artifacts"):
                        fail(f"{reference} has no artifacts; an empty accepted execution cannot attest")
                    for artifact in execution.get("artifacts", []):
                        path = confined_artifact(run_dir, artifact["reference"])
                        if not path.is_file():
                            fail(f"{reference} artifact {artifact['reference']} is missing")
                        if hashlib.sha256(path.read_bytes()).hexdigest() != artifact["sha256"]:
                            fail(f"{reference} artifact {artifact['reference']} hash mismatch")
                    verified.append(reference)
                    continue
                if not execution.get("artifacts"):
                    fail(f"{reference} has no artifacts; an empty accepted execution cannot attest")
                if not tool or not execution.get("tool_version"):
                    fail(f"{reference} accepted execution lacks tool identity (tool/tool_version)")
                if execution.get("outcome") not in ("passed", "findings", "failed"):
                    fail(f"{reference} accepted execution outcome {execution.get('outcome')} cannot attest")
                for artifact in execution.get("artifacts", []):
                    path = confined_artifact(run_dir, artifact["reference"])
                    if not path.is_file():
                        fail(f"{reference} artifact {artifact['reference']} is missing")
                    if hashlib.sha256(path.read_bytes()).hexdigest() != artifact["sha256"]:
                        fail(f"{reference} artifact {artifact['reference']} hash mismatch")
                print(f"attest: WARNING {reference} attested without inventory validation "
                      f"(operator --accept-unvalidated)", file=sys.stderr)
            else:
                fail(f"{reference} uses unvalidated tool {tool}; pass --accept-unvalidated {reference} "
                     f"only on operator trust, or provide a parser for it")
            verified.append(reference)

    if args.require_explicit_config or plan.get("strict"):
        state = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
        if state.get("config_source") != "explicit" and not args.allow_candidate_config:
            fail("run was not produced with an explicit operator --config; "
                 "pass --allow-candidate-config only on operator trust")

    if args.require_schema_identity:
        state = json.loads((run_dir / "state.json").read_text(encoding="utf-8"))
        steps = state.get("steps", {})
        found_policy_execution = False
        for entry in report.get("checks", []) + report.get("reviews", []):
            execution = entry.get("execution") or {}
            check_id = execution.get("reference", "").split("/")[0]
            if check_id.startswith("database-policy-tests"):
                found_policy_execution = True
                step = steps.get(check_id) or {}
                if step.get("schema_identity_mismatch"):
                    fail(f"{execution.get('reference')} schema identity does not match the "
                         f"operator expected_schema_sha256 pin")
                identity = step.get("schema_identity_sha256") or ""
                if not (len(identity) == 64 and all(c in "0123456789abcdef" for c in identity)):
                    fail(f"{execution.get('reference')} has no verified schema identity; "
                         f"configure supabase.schema_identity_command")
                schema_artifacts = [a for a in execution.get("artifacts", [])
                                    if a.get("reference", "").endswith(".schema.txt")]
                if not schema_artifacts:
                    fail(f"{execution.get('reference')} has no schema identity artifact; "
                         f"the recorded identity is not bound to raw evidence")
                for artifact in schema_artifacts:
                    path = confined_artifact(run_dir, artifact["reference"])
                    if not path.is_file():
                        fail(f"{execution.get('reference')} schema artifact {artifact['reference']} is missing")
                    digest = hashlib.sha256(path.read_bytes()).hexdigest()
                    if digest != artifact["sha256"] or digest != identity:
                        fail(f"{execution.get('reference')} schema identity does not match its artifact")
        if not found_policy_execution:
            fail("--require-schema-identity set but the report has no database-policy-tests execution")

    if remaining_occurrence_accepts:
        fail(f"unmatched --accept-occurrence-state entries: {sorted(remaining_occurrence_accepts)}")

    if args.override_log:
        log_path = Path(args.override_log)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        report_sha = hashlib.sha256(report_bytes).hexdigest()
        records = ([{"kind": "accept_unvalidated", "reference": ref} for ref in sorted(accepted & set(verified))]
                   + [{"kind": "accept_state", "fingerprint": fp} for fp in sorted(accept_state & set(findings))]
                   + [{"kind": "accept_occurrence_state", "occurrence": key} for key in sorted(matched_occurrences)])
        with log_path.open("a", encoding="utf-8") as handle:
            for record in records:
                handle.write(json.dumps({**record, "issuer": args.issuer, "plan_id": plan["plan_id"],
                                         "report_sha256": report_sha}, sort_keys=True) + "\n")

    attestation = {"version": 1, "issuer": args.issuer, "plan_id": plan["plan_id"],
                   "report_sha256": hashlib.sha256(report_bytes).hexdigest(),
                   "registry_sha256": None, "verified_runs": sorted(set(verified))}
    if args.registry:
        registry_bytes = Path(args.registry).read_bytes()
        attestation["registry_sha256"] = hashlib.sha256(registry_bytes).hexdigest()
    if args.require_provenance or plan.get("strict"):
        import os
        key = os.environ.get(args.provenance_key_env, "")
        if not key:
            fail(f"provenance key environment variable {args.provenance_key_env} is not set")
        bound = {"plan_id": attestation["plan_id"], "report_sha256": attestation["report_sha256"],
                 "registry_sha256": attestation["registry_sha256"],
                 "verified_runs": attestation["verified_runs"],
                 "issuer": attestation["issuer"], "version": attestation["version"]}
        attestation["provenance_hmac"] = hmac.new(
            key.encode(), review.gate.encoded(bound), hashlib.sha256).hexdigest()
    text = json.dumps(attestation, indent=2, sort_keys=True) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
