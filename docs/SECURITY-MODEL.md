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

## Strict execution inputs

Use a trusted installation outside the candidate. Installed launchers ignore `REVIEWGATE_SCRIPTS`. A checkout accepts this development override only for non-strict commands.

For `run --strict`, strict aliases and `pre-pr`, supply `--config` and a trusted `--config-sha256`. An external config under the operator's `REVIEWGATE_TRUSTED_CONFIG` directory may omit the pin. An empty JSON object selects defaults. For direct executable overrides, scanner rules and script paths, use absolute files outside both the repository and run directory. Keep them under that trusted directory or include their expected SHA-256 digests in the config. For example, replace the placeholder with the digest of the approved rules file before pinning this config.

```json
{
  "semgrep": {"config": "/trusted/rules.yml"},
  "input_sha256": {"/trusted/rules.yml": "<64 lowercase hex digits>"}
}
```

The system Python and operator PATH remain trusted. Review interpreter options, dynamically loaded dependencies, nested configuration and tool defaults separately. The runner checks direct file inputs only. It cannot certify everything a command loads.

Use a separate external run directory per concurrent job. Resume with the same policy and snapshot to rebuild the selected steps. Legacy or interrupted runs need a fresh execution before assembly. Automated checks and providers are selected again on each run. Manually ingested reviews have their own snapshot and reviewer checks. Individual JSON writes use atomic replacement. The manifest detects inconsistent local state and binds strict report evidence to execution inputs. A same-user writer can still replace state and artifacts together.

## What strict mode proves

- The report binds to one exact Git snapshot and one trusted policy digest.
- Every declared execution has at least one hashed artifact.
- Parser-backed inventories match recorded findings exactly, including severity, category, state, blocking, and occurrences.
- Attestation runs cover every declared execution reference.
- A provenance HMAC is mandatory in strict mode. It binds plan, report, registry, verified runs, issuer, and version to the operator key.

Attestation proves authenticity and consistency under the signing/deployment trust assumptions. It does not prove that a model understood the code, that a graph is complete, that scanner rules are correct, that a test exercised the defect, or that the final verdict is substantively correct.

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

## V5 isolation qualification

Before claiming restricted-lane isolation for a deployment, run
`python evals/check_v5_isolation.py --policy PATH` with an approved
operator policy. It exits `0` only on a complete proof, `1` on a failed
assertion, and `2` when the policy is unavailable. Qualification is never
enabled automatically from fixture tests.

Worker policy must pin the runtime binary SHA-256 (`runtime_sha256`),
expected `runtime_version`, image digest, image inspect config digest
(`image_config_sha256`), entrypoint binary digests (`entrypoint_sha256`),
and operator-approved `mount_roots`. Jobs may only mount the verified
bundle, approved tool paths, a scratch directory under the approved root,
and explicit operator-approved read-only mounts; arbitrary job or
candidate mount sources are rejected before invocation. Runtime hashing
and version checks fail closed, and every execution records provenance
and `cleanup_verified` in its result. Cleanup must be confirmed by a
positive runtime list query showing the container name is absent.

The isolation probe scans complete scratch trees in bounded streaming
(raw, base64 and hex canary forms) and fails closed when the scan cap,
links, or unreadable entries prevent a complete scan. Pinning the runtime
client and image provenance does not prove the container daemon, host
kernel, or supply chain is uncompromised; those remain deployment trust
assumptions. Live Linux and Windows Docker qualification evidence is
still required before any `hostile_ready` claim and is not fabricated
from argv inspection.
