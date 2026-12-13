# Final Hardening Release Plan (V4)

Baseline: main at 3abae3d. Branch: feat/final-hardening-v4.
Baseline suite: 61 tests OK, 2 skipped, on Windows before any change.

## Audit verdicts against current source

| ID | Verdict | Evidence |
|---|---|---|
| CR-015 workspace integrity | CONFIRMED | execute_scanner and run_ai_review never re-verify the workspace after a tool runs. Concurrent AI jobs share one workspace. Config command steps write into the canonical snapshot. Child processes of a timed out tool survive. |
| CR-016 explicit boundary coverage | CONFIRMED | Verifier readiness credits boundaries inferred per covered path in assemble. Finding node locations credit coverage in extract_coverage_paths. No reviewed, omitted, or incomplete states exist. |
| CR-017 occurrence-level triage | PARTIAL | Occurrences carry line and source only. No native tool identifier. No per occurrence state. Triage flips every occurrence together. |
| CR-018 strict output contracts | PARTIAL | Parsers validate top level shapes. Semgrep errors are ignored. Partial finding nodes are silently skipped. Incomplete status markers are not detected. |
| CR-019 Supabase snapshot integrity | CONFIRMED | Step bindings hash the project ref only. No migration set identity. No schema identity. |
| CR-020 trusted execution separation | PARTIAL | Attestation and HMAC exist. Reviewer identity is free text. No override audit log. Producer does not control executions. |

## Phase plan

Phase 1a, workspace integrity. Verify the workspace after every material execution. A failed check turns the step into an error with findings cleared. AI reviews and parserless config command steps run in per job disposable copies. Process timeouts kill the whole process group. Acceptance: a fake source modifying scanner cannot produce PASS. A fake source modifying AI reviewer cannot produce PASS. A timed out tool leaves no child process behind.

Phase 1b, explicit boundary coverage. Coverage records carry path, boundary, and state. Reviewed pairs require evidence. Finding locations never credit coverage. Ingested reviews supply explicit records. Acceptance: a review covering a file without naming its boundaries leaves INCOMPLETE. An omitted record stays visible as omitted. Attestation rejects reported pairs outside artifact evidence.

Phase 1c, occurrence identity. Occurrences gain native identifiers where tools provide them, a stable occurrence id, and an optional state. Triage can target one occurrence. A confirmed occurrence blocks even when sibling occurrences are refuted. Acceptance: two occurrences of one fingerprint triage independently. Old registry files without occurrence states still verify.

Phase 1d, output contracts. Generic parsing raises on incomplete status markers and partial nodes. Semgrep error arrays fail the step. Gitleaks items must be objects. Acceptance: malformed and partial outputs become error steps, never clean passes.

Phase 1e, Supabase snapshot identity. Step bindings include a digest of the candidate migration set and database config. Acceptance: editing a migration changes the binding and forces rerun. Lint still never satisfies authorization tests.

Phase 1f, trusted execution separation. Attester gains an optional trusted reviewer map and an append only override log. Security model documentation states the honest limit. HMAC proves key holder authenticity only. Acceptance: an unlisted reviewer fails attestation when the map is required. Every operator override lands in the log.

Phase 2, agent native skill. SKILL.md gains natural language routing and the 15 step behavior in condensed form. Host capability matrix documents verified and unverified claims honestly. Acceptance: skill validator passes. Docs mark unchecked host facts as unverified.

Phase 3 and 4, CLI and machine interface. New subcommands doctor, init, status, findings, report, review, resume, pre-pr, and audit join the existing set. A reviewgate console entry point ships through pyproject packaging. Editable install is the documented path because a wheel would not bundle the skills tree. A --json envelope serves every command. Acceptance: every documented example parses. Envelope fields validate against the response schema. Exit codes stay 0, 1, and 2.

Phase 5 and 6, reviewer workflows and routing. Existing adapters stay. Mode floors never weaken mandatory policy. Acceptance: fast mode on a high risk policy still plans DEEP checks.

Phase 7, remediation. Documented flow only. Review only never writes. Two cycle cap stays in the skill text. Acceptance: docs state the prohibitions.

Phase 8, configuration. Example profiles for generic, Python, TypeScript React, Supabase, and multi tenant repositories. Config discovery falls back to reviewgate.json at the repo root. Acceptance: init writes a proposed config once and never overwrites.

Phase 9, performance. No new services. Discovered tooling already reuses steps. Per job copies add disk use only inside the run directory. Acceptance: suite runtime stays in the same order of magnitude.

Phase 10, testing. Regression tests per confirmed CR item. CLI tests for envelope, doctor, init, status, findings, and report. Full suite on Windows and Linux. Acceptance: all tests pass on both systems. Untestable integrations report as unverified.

Phase 11, benchmark. Fixtures may extend. Comparative runs A through H do not run this release. No superiority claims ship. Acceptance: benchmark doc states not run with reasons.

Phase 12, packaging docs. README install and troubleshooting. Security model. Migration notes. Acceptance: docs match the executable implementation.

## Dependencies

CR-016 coverage records feed the attester coverage check. CR-017 occurrence states feed verifier readiness. CLI envelope reads the same state files the runner writes. Packaging depends on nothing new. Stdlib only stays in force.

## Non goals

No MCP server. No web UI. No persistent daemon. No new Python dependencies. No production database access. No UniSys specifics in the global skill.
