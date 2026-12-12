# Migration notes. V2.1 to V3

## What stays

- `scripts/verify-report.py` keeps its plan, verify, registry, and fingerprint commands.
- Report schema v2 stays unchanged. Existing V2.1 reports still verify.
- Profiles keep their shape. `required_checks`, `surface_checks`, `high_risk_paths`, `surfaces`, and `require_registry` mean the same.
- Modes FAST, STANDARD, DEEP, and ARCHITECTURE keep their meaning.

## What changes

- A required check may now record status PASS with outcome `findings`. The raw outcome and exit code stay in the execution record. A confirmed blocking finding still forces a FAIL verdict. An unverified blocking finding still forces INCOMPLETE.
- Reports produced for V2.1 that marked a completed scanner run as FAIL only to carry refuted findings need re-triaging under the new rule. The verdict logic updates. Finding fingerprints stay stable.

## New files

- `scripts/review.py`. Unified CLI for preflight, plan, run, assemble, ingest-review, triage, handoff, and verify.
- `scripts/attest-report.py`. Operator-run trusted evidence producer. Keep it outside implementation-agent control.
- `references/supabase-postgres-security.md`. Generic Supabase and PostgreSQL security checklist.
- `docs/V3-PLAN.md`. Architecture and acceptance record.

## Strict mode notes

- A strict PASS now needs an executed primary review. The host review must arrive through `ingest-review` with an execution record and artifact hashes. A bare placeholder review stays INCOMPLETE.
- The attester recomputes scanner finding inventories from raw artifacts. A report that drops or relabels a scanner finding fails attestation.
- Deepsec remains off unless the operator enables it in config and passes `--authorize-deepsec`.
