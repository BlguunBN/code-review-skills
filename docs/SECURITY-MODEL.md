# Security model

This document states what the gate proves and what it does not prove. Read it before relying on a strict PASS.

## Roles

Six roles exist. Keep them separate for strict enforcement.

1. Implementation agent. Writes candidate code. It must not control evidence.
2. Candidate execution environment. Runs candidate code and tests. Treat it as hostile.
3. Evidence runner. Executes scanners and reviewers. It records raw artifacts and exit codes.
4. Independent reviewer. Inspects the pinned snapshot. It must not be the implementation agent.
5. Attestation producer. An operator-run step outside agent control. It recomputes inventories from raw artifacts and signs the result.
6. Final verifier. Independently checks report, snapshot, policy, coverage, and attestation.

The verifier in `verify-report.py` stays independent from the runner in `review.py`. Self-review by the implementation agent is advisory only.

## What strict mode proves

- The report binds to one exact Git snapshot and one trusted policy digest.
- Every declared execution has at least one hashed artifact.
- Parser-backed inventories match recorded findings exactly, including severity, category, state, blocking, and occurrences.
- Attestation runs cover every declared execution reference.
- A provenance HMAC is mandatory in strict mode. It binds plan, report, registry, verified runs, issuer, and version to the operator key.

## What strict mode does not prove

- HMAC proves authenticity only against whoever holds the key. It does not prove a review happened.
- Hash matching proves report to artifact consistency. It does not prove tools executed.
- A separate directory does not equal a sandbox. Workspace verification detects change. It does not prevent change.
- Coverage entries are accounting records. They prove a reviewer claimed a path and boundary with evidence text. They do not prove the review was competent. A reviewed claim requires an artifact-bound execution record; paths outside the plan snapshot are rejected.

## Workspace integrity

Scanners run against a materialized per-plan workspace. The runner verifies the workspace after material executions. AI reviewers and parserless commands run in disposable per-job copies that get discarded.

Verification is detection, not isolation. For strict enforcement against hostile candidate code, run tests and scanners under real operating system isolation with restricted filesystem, credentials, network, and privileges. The gate does not provide that isolation itself.

## Secrets and data handling

- Secret material from scanners is never copied into reports. Gitleaks runs with full redaction.
- Reports and run directories can contain sensitive paths and findings. Store them privately.
- Deepsec uploads code only with explicit operator authorization.
- Production credentials and real user data never belong in a review run.

## Residual risks

- An operator who accepts unvalidated executions weakens strict claims. Every acceptance lands in the override log when `--override-log` is set.
- A compromised attestation key breaks provenance. Protect keys outside candidate reach.
- Tools other than the installed set stay unverified until exercised locally.
