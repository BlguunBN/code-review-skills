# Changelog

All dates are commit dates from git history.

## V4.1 — unreleased (branch fix/v4.1-correctness, base 6ad35e7)

Correctness patch. No new features, tools, or architectural changes.

- Pre-PR now separates review completion, pending attestation, and verified readiness. `pre-pr` returns a trusted PASS only after attestation verifies against the strict policy.
- CLI response schema corrected. Envelopes now carry `finding_count` and `readiness`. `required_checks` is an array and `findings` is an integer count, matching the implementation.
- Strict runs reject candidate-controlled `reviewgate.json` auto-discovery. The operator config hash and source are persisted on the run state. Steps bind config, ruleset, and executable identities.
- Occurrence-level dispositions now require explicit operator acceptance at attestation time. Refuting one occurrence cannot silently hide another.
- Disposable AI reviewer workspaces are integrity-verified after execution. Evidence from modified candidates is rejected.
- Supabase steps can bind a schema identity hook result. Attestation can require it. Migration hashing alone no longer implies schema identity.
- Partial AI outputs preserve findings without coverage credit and cannot attest as complete.
- In-repo run directories must be gitignored or outside the repository.
- Wheel packaging verified. Wheel installs bundle skill assets as data files. Editable install and direct Python invocation remain supported.
- Live tool verification added in this environment. Real Semgrep, Zizmor, Gitleaks, and OSV-Scanner runs against isolated synthetic repositories pass through the framework. Supabase CLI and Deepsec are verified at version/help level only.

## V4 — 6ad35e7 (2026-12-13)

Final hardening release.

- Workspace integrity verification around executions, with disposable copies for AI reviewers and write-capable steps.
- Explicit per-boundary coverage records. Coverage is never inferred from finding locations.
- Occurrence-level identity with native tool identifiers.
- Strict output shape validation for scanners and AI reviewers.
- Supabase migration-set binding into step inputs.
- Trusted reviewer enforcement and override audit logging at attestation.
- Agent-native CLI. `doctor`, `init`, `status`, `findings`, `report`, `review`, `resume`, `pre-pr`, and `audit` commands. Machine-readable JSON envelopes on every command. `reviewgate` entry point.
- Security model, agent host capability matrix, migration notes, and example profiles.

## V3.1 — 9b6eaad (2026-12-13)

- Fail-closed attestation with parser inventory recomputation.
- Immutable per-plan workspaces for committed, staged, and working scopes.
- Evidence-based coverage. No fabricated coverage claims.
- Scanner disposition fix. Completed scans with refuted findings can pass while preserving raw outcomes.
- Occurrence preservation in deduplication. Distinct occurrences of one rule stay individually traceable.

## V3 — b218724 (2026-12-13)

- Executable review CLI with deterministic scanner adapters, OpenQodex and Deepsec adapters, resumable runs, and finding normalization.
- Trusted attestation producer and strict verification mode.

## V2.1 — 32e638c (2026-12-13)

- Strict verification with pinned trusted policy and external attestation.
- Per-reviewer coverage tracking.
- Multi-file Git benchmark fixtures.

## V2 — f71ab0f (2026-12-13)

- Review readiness gate with schema v2 execution records.
- Risk routing and security references.

## Initial — d8a47d5 (2026-12-13)

- code-quality-gate, code-review, and codebase-design skills.
