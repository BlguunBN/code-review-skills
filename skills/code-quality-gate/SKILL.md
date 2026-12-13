---
name: code-quality-gate
description: Use when a task requests a code quality gate, diff cleanup, branch or PR review, defensive security review, or architecture audit.
---

# Code Quality Gate

Match review effort to the affected behavior and risk. Default to STANDARD and escalate when the change crosses a trust boundary or shared contract. Honor the requested mode and scope. A review-only request permits inspection, authorized checks, and findings. Implement fixes when requested.

| Mode | Use for | Quality pass |
| --- | --- | --- |
| FAST | Localized fix, translation, or minor UI change | Inspect the diff and run targeted lint or tests as applicable. |
| STANDARD | Normal feature or bounded refactor | Inspect affected callers and run relevant lint, type checks, and tests. |
| DEEP | Substantial PR, shared contract change, auth, sensitive data, or database change | Follow the [review protocol](references/review-protocol.md). Check contracts and failure paths, then run relevant integration tests and builds. |
| ARCHITECTURE | Codebase or subsystem audit, or design for a broad refactor | Follow the architecture audit below. Implement a selected proposal after approval. |

## Inspect and verify

- Map natural requests to modes without asking the user to name scripts. Review my changes means STANDARD on the current scope. Deep security review means DEEP. Find and fix means review first, then authorized remediation within two cycles. PR readiness means strict pre-PR verification. Audit a subsystem means ARCHITECTURE.
- Boundary coverage must come from explicit reviewer records with reviewed, omitted, or incomplete states. Reviewing a file never proves every boundary on that file was investigated.

- Use the current diff for work in progress and the actual PR target or explicit comparison base for branch review. A requested PR readiness decision also uses the [review protocol](references/review-protocol.md).
- Check a potential finding against the changed code, affected behavior, and baseline before reporting it. Distinguish regressions from pre-existing failures and debt.
- For cleanup, look for redundant comments, wrappers, unnecessary defensive branches, and unsafe casts on changed lines. Preserve behavior, tests, validation, access checks, and meaningful error handling.
- Run the repository's configured checks before model review. Use Oxlint where configured. Lint migrations and new tooling require a separate request.
- Classify changed surfaces using [risk classification and tool routing](references/tool-routing.md). For a pre-PR readiness decision, use [strict verification](references/pre-pr-gate.md) with a pinned trusted policy and externally authenticated run evidence. Use consistency-only checks during drafting. Report failed optional checks and verify their material findings. Missing required evidence or stale results block readiness.
- For an executable run, use the unified CLI in `scripts/review.py` (`run`, `triage`, `ingest-review`, `assemble`, `verify`) or the `reviewgate` wrapper (`doctor`, `init`, `status`, `review`, `pre-pr`, `audit`, `resume`, `findings`, `report`). It discovers scanners, preserves raw outputs, runs every tool inside a verified per-plan workspace, and delegates verdict checks to `scripts/verify-report.py`. The operator-run producer in `scripts/attest-report.py` creates strict attestations, validates every execution inventory fail-closed, and must stay outside implementation-agent control. For Supabase or PostgreSQL changes, also read the [Supabase/PostgreSQL security reference](references/supabase-postgres-security.md). See [the V4 plan](../../docs/V4-PLAN.md) and [security model](../../docs/SECURITY-MODEL.md) for architecture and migration notes.

## Independent review

Give every reviewer the same pinned base and candidate. Record which paths and planned boundaries each reviewer actually covered. High-risk readiness requires separate independent coverage of each planned high-risk boundary and its paths. Use [code-review](../code-review/SKILL.md) for committed comparisons when delegation is authorized. For staged and working-tree reviews, give a read-only reviewer the frozen candidate and supporting context. Use the [reviewer adapters](references/independent-review.md) if a configured tool fits the scope. If independent coverage is missing, review directly and record **INCOMPLETE** unless a confirmed blocker already makes the verdict **FAIL**. Cap automated review-and-fix cycles at two when fixes are authorized.

## Defensive security review

For an explicit security review or a DEEP review involving access controls, trust boundaries, or sensitive data, read the [security review guide](references/security-review.md). Select checks that cover the changed boundary. When Deepsec is requested or selected, use the [Deepsec workflow](references/deepsec.md) for setup, scope, and fallback.

## Architecture audit

Use [codebase-design](../codebase-design/SKILL.md) if available. Map a representative flow from entry point through policy and state to side effects, then sample other callers before generalizing. Identify who owns the invariant and how callers can verify it. For each proposal, name one realistic change it makes easier, which callers would change, and which behavior must survive. Check whether similar policies serve different roles or lifecycles before proposing consolidation. Rank proposals by impact, migration risk, and effort.

## Example prompts

- `Fix the settings toggle using $code-quality-gate in FAST mode.`
- `Use $code-quality-gate in DEEP mode against the actual PR base. Report findings only.`
- `Use $code-quality-gate in DEEP mode with Deepsec on this PR. Report findings only.`
