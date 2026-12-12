# Migration V3 to V3.1

V3.1 hardens the executable gate. The verifier entry point and report schema stay compatible. The changes below affect operators who run scanners, ingest reviews, or attest reports.

## Immutable workspace

Scanners and AI reviewers no longer read the live checkout. `run` materializes an immutable workspace at `RUN_DIR/workspace` from the plan snapshot. Verification recomputes HEAD, index hash, working fingerprint, and changed paths against the plan. A mismatch fails the run with exit 2. Live edits after planning cannot change what gets scanned. Reviewers must inspect the workspace tree, not the live checkout.

## Coverage from evidence only

AI review coverage now comes from tool output. Accepted evidence is finding paths plus explicit coverage keys (`coverage_paths`, `files_reviewed`, `reviewed_files`, `scanned_files`, `coverage`) in the raw JSON. Uncovered high-risk boundaries produce INCOMPLETE verdicts through the verifier readiness gaps. Ingested reviews need real `coverage_paths` too.

## Distinct database checks

`database-policy-tests` no longer runs `supabase db lint`. Check IDs are now distinct.

- `database-lint` runs `supabase db lint`.
- `database-policy-tests` runs `supabase test db` (pgTAP authorization tests).
- `database-security-advisor` runs `supabase db advisors --type security`. It runs only when the operator sets `supabase.advisors_enabled` and the linked project ref is not in `supabase.forbidden_project_refs`.
- `authorization-tests` has no built-in adapter. Operators configure it through `commands`.

## Fail-closed attestation

The attester validates every execution inventory. Parser-backed tools (gitleaks, osv-scanner, semgrep, zizmor, openqodex, deepsec) must recompute to the exact recorded fingerprint set, severity, category, and occurrences. Non-parser executions (for example `supabase db lint` outputs or custom operator commands) now fail unless the operator passes `--accept-unvalidated REF` for each one. `--require-provenance --provenance-key-env VAR` adds an HMAC over plan, report, registry, and verified runs. The verifier accepts `--require-attestation-hmac` to demand it.

Old non-strict reports stay valid. Strict runs that relied on silent attestation of unvalidated tools must add explicit accept flags or provenance.

## Finding occurrences

Findings now carry `occurrences` (line plus source per occurrence). Dedup merges occurrences for the same rule, path, and symbol. Distinct occurrences stay visible. The fingerprint formula is unchanged, so existing registries stay compatible.

## Ingested review binding

Ingest payloads must carry the exact `snapshot_id` and `plan_id` from the plan. Coverage paths must be a subset of planned paths. Execution artifacts must exist inside the run directory with matching hashes.

## Cache binding

Cached steps bind plan, snapshot, tool version, executable hash, ruleset hashes, config hash, and implementation hash. Error-outcome steps are never reused. They rerun on the next invocation.

## Version support

Preflight reports supported version floors per adapter (gitleaks 8.19+, osv-scanner 2.0+, semgrep 1.0+, zizmor 1.0+, supabase 2.0+, openqodex 0.29+ within major 0). Incompatible known versions produce error steps instead of executions.
