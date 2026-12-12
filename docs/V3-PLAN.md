# V3 plan: risk-adaptive executable review framework

V3 keeps the V2.1 verifier as the independent authority and adds a thin, stdlib-only
Python CLI around it. No server, database, dashboard, or new Python dependencies.
Python 3.11+ and Git are the only requirements. Optional tools are discovered at
runtime and fail as visible `INCOMPLETE` evidence, never as silent passes.

## Architecture

| File | Role |
| --- | --- |
| `skills/code-quality-gate/scripts/verify-report.py` | V2.1 verifier, unchanged entry point. Plans snapshots, validates reports, authenticates external attestations in strict mode. V3 fixes one inconsistency (Phase 1 below). |
| `skills/code-quality-gate/scripts/review.py` | Unified CLI: `preflight`, `plan`, `run`, `ingest-review`, `triage`, `assemble`, `handoff`, `verify`. Delegates planning and strict verification to the verifier subprocess. Loads verifier functions only for finding fingerprints and verdict computation. |
| `skills/code-quality-gate/scripts/attest-report.py` | Operator-run trusted evidence producer. Verifies artifact hashes and scanner finding inventories, then emits the attestation the verifier consumes. Run by the operator or protected workflow, never by the implementation agent. |
| `skills/code-quality-gate/references/supabase-postgres-security.md` | Generic Supabase/PostgreSQL review checklist (RLS, grants, privileged functions, storage, tenant isolation). No project-specific rules. |
| `skills/code-quality-gate/references/pre-pr-gate.md` | Gate semantics, updated for the Phase 1 disposition rule. |
| `evals/test_review.py` | Mocked-tool, failure-path, resume, and end-to-end tests for the CLI and attester. |

Run state is plain JSON and raw tool output under one operator-chosen run
directory. A rerun reuses a step only when the plan ID is unchanged and the raw
artifact hash still matches. A changed snapshot produces a new plan ID and
invalidates prior steps.

## Phase 1 fix (scanner disposition)

`verify-report.py` previously allowed a `findings` execution outcome only on
reviewers. A required scanner check that completed with findings could not be
recorded `PASS`, and recording `FAIL` blocked readiness even when every finding
was refuted or non-blocking. The fix allows `PASS` with outcome `findings` for
checks and reviews alike, preserving the raw outcome and exit code. Finding
level enforcement is unchanged: confirmed blocking findings still fail and
unverified blocking findings still leave readiness incomplete, regardless of
check status.

## Routing

The trusted project policy sets `required_checks`. The CLI attempts every
required check and records unavailable adapters as `INCOMPLETE` executions, so
a missing mandatory check always surfaces as a gap. Suggested checks run in
STANDARD and DEEP modes when an adapter or configured command exists. FAST runs
only required checks. ARCHITECTURE runs required checks plus review handoffs.
AI reviews are capped (default 2 concurrent, configurable). Reviewers are
read-only. Nothing merges, deploys, or uploads source on its own. Deepsec runs
only when configured by the operator and explicitly authorized per run.

## Adapters

| Check id | Adapter | Command form | Missing tool |
| --- | --- | --- | --- |
| `secret-scan` | Gitleaks v8 | `gitleaks git <repo> --report-format json --report-path <raw> --redact=100` | `INCOMPLETE` execution |
| `dependency-scan` | OSV-Scanner v2 | `osv-scanner scan source -r <repo> --format json --output-file <raw>` | `INCOMPLETE` execution |
| `static-source-analysis` | Semgrep CE | `semgrep scan --metrics=off --json-output <raw> --config <local config> <repo>` | `INCOMPLETE` execution |
| `workflow-analysis` | Zizmor | `zizmor <repo> --format=json` (captured to raw artifact) | `INCOMPLETE` execution |
| `database-policy-tests` | Supabase CLI | `supabase db lint` locally. Remote advisors only with explicit operator config. | `INCOMPLETE` execution |
| any id | Operator command | argv array from the trusted operator config, never from candidate files | `INCOMPLETE` execution |
| independent review | OpenQodex | `openqodex review --format json --output <raw> [--base <ref>]` | Handoff brief plus `INCOMPLETE` placeholder |
| independent review | Trail of Bits | Host-agent handoff naming the installed plugin skills. No upstream content copied. | Handoff brief only |
| independent review | Deepsec | Operator-configured command, run only with `--authorize-deepsec` | Recorded as not run |

Finding normalization is total for deterministic scanners: every raw finding
becomes a report finding (state `unverified`) or is merged into an identical
fingerprint (`rule`, `path`, `symbol`) with the merge counted in run state.
Raw exit codes and artifacts are preserved verbatim. Secret-bearing fields
from scanner output are never copied into evidence text.

## Tool versions observed during development

| Tool | Version | License |
| --- | --- | --- |
| OpenQodex | 0.29.0 installed (0.29.3 latest upstream) | Apache-2.0 |
| Gitleaks | 8.28.0 | MIT |
| OSV-Scanner | 2.7.1 | Apache-2.0 |
| Semgrep CE | not installed locally; adapter targets documented CE flags | LGPL-2.1 engine, rules under Semgrep Rules License |
| Zizmor | not installed locally; adapter targets documented `--format=json` | MIT |
| Supabase CLI | not installed locally; adapter targets documented `db lint` | MIT |
| pgTAP | reference only (test shape in the Supabase reference) | permissive custom notice |
| Trail of Bits skills | handoff only, upstream marketplace install | CC-BY-SA-4.0 |
| Deepsec | handoff/configured command only (`deepsec` npm 2.3.16) | Apache-2.0 |

OpenQodex documents macOS/Linux support; Windows behavior is unverified
upstream. The CLI records its actual exit code and output either way.

## Milestones and acceptance tests

1. Phase 1 fix plus regression tests for refuted, confirmed, and unverified
   findings on a required scanner check. (done, `evals/test_gate.py`)
2. CLI preflight, planning delegation, scanner adapters, normalization,
   dedupe, resumable run state. (`evals/test_review.py` mocked tools)
3. OpenQodex, Trail of Bits handoff, and guarded Deepsec paths. (mocked in tests)
4. Supabase lint adapter and generic reference. (missing-CLI test)
5. Attester with artifact hash and inventory verification. (tamper tests)
6. End-to-end consistency and strict runs in a temporary Git repository,
   then the full regression suite on Windows. Linux runs in CI.

## Non-goals

No hosted service, no dashboard, no automatic remediation, no source upload,
no project-specific rules in this generic framework, and no fabricated
benchmark numbers. Benchmark comparisons remain manual runs recorded in
`evals/benchmark.md`.
