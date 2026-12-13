# Benchmark results

Baseline commit 6ad35e7 plus the V4.1 correctness patch on branch fix/v4.1-correctness.
Recorded 2026-12-13 in the release-prep session.

## Deterministic subset

The deterministic harness runs inside the unit suite.
The suite materializes four Git benchmark cases.
Case ids are ledger-summaries, approval-notices, record-labels, and dispatch-retry.
Two cases carry seeded findings for agent review.
Two cases are clean negative controls.
The harness tests pass on Windows and Linux in the recorded suite runs.
See the test results section of the release report for counts and scope notes.

## Live tool smoke subset

Real tools ran against isolated synthetic repositories through the framework.
The gated integration suite passed all 4 tests.
Outcomes were real findings for Gitleaks, Zizmor, and Semgrep.
The OSV-Scanner test accepts a findings, failed, or error outcome on the vulnerable pin.
It never accepts a silent clean pass on that pin.

| Tool | Version observed | Result |
| --- | --- | --- |
| Gitleaks | 8.28.0 | Synthetic token flagged in committed scope |
| OSV-Scanner | 2.7.1 | Vulnerable pin did not pass clean |
| Zizmor | 1.33.1 | Template injection flagged |
| Semgrep | 1.189.0 | Local eval rule flagged |
| Supabase CLI | 3.6.0 via npx | Version smoke only |
| Deepsec | 2.3.16 via npx | Help and version smoke only |

Semgrep needs its Scripts directory on PATH on this machine.
The semgrep wrapper fails to find pysemgrep otherwise.
The framework reports that failure as an error step.

## Agent comparisons not run

Conditions A through H were not run in this session.
No plain-agent runs executed.
No V2.1, V3.1, OpenQodex, Trail of Bits, or Deepsec comparison runs executed.
No CodeRabbit or Greptile runs executed.
No precision, recall, token, runtime, or cost numbers are claimed.
Earlier pilot numbers in evals/benchmark.md belong to a prior session.

## Claim boundary

Deterministic harness passage proves fixture handling and verifier behavior.
Live smoke passage proves adapter wiring for the installed tools listed above.
Neither proves detection quality against agent reviewers.
No superiority claim is made over CodeRabbit CLI or Greptile.
