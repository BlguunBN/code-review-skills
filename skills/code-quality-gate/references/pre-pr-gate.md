# Verify pre-PR readiness

The gate requires Python 3.11+ and Git. Call [the verifier](../scripts/verify-report.py) by its installed path from the repo you are reviewing. It reads local Git and JSON, writes its result to stdout, and runs no checks or agents.

## Capture one review plan

```sh
python /path/to/verify-report.py plan --strict --scope committed --base origin/dev --candidate HEAD --profile /trusted/review-policy.json --policy-sha256 "$TRUSTED_POLICY_SHA256"
```

Use the actual PR target. `committed` resolves the target, merge base, and candidate commits. Read those Git objects with `git --no-replace-objects` or use a detached read-only checkout with replacement refs disabled. For a standard branch review, verify with the current branch head and target so movement invalidates the plan. Pin refs to immutable SHAs inside reviewer briefs.

- `staged` identifies the index and committed base. Use a fresh local directory populated from the index, for example with `git checkout-index --all --prefix=<absolute-directory-with-trailing-slash>`, and check for checkout filters that transform files. Read index blobs directly for exact file contents. Keep unstaged contents out of this review.
- `working` includes tracked file contents, index state, deletions, and nonignored new files. Copy the intended candidate to an isolated directory while no one is editing the source, then rerun `plan` in the original checkout and compare IDs. Review the staged and unstaged layers using the captured index and on-disk versions. Needed ignored files require an explicit separately verified check. Use committed scope for submodules, sparse checkouts, or tracked files marked assume-unchanged.
- Put transcripts, reports, and copied snapshots outside the repository or in already ignored paths. Creating an untracked report inside working scope changes the candidate. Recalculate the plan before handing off and again after verification. Discard evidence for a changed snapshot.
- Use `--surface` for trust boundaries established by source that the path classifier cannot infer. Use `--min-risk high` to raise risk explicitly. Use the same arguments for planning, verifying, and registry updates.

## Record evidence and run the gate

Use [the report schema](../schemas/review-report.json) and [example report](examples/review-report.json). Copy `snapshot_id` and `plan_id` from `plan`. Each check and review records the same snapshot and a reference to its evidence. An execution record gives the tool and version, unique run reference, normalized outcome, exit code (null for services without one), and artifact references with SHA-256 hashes. Normalize scanner exits using the installed tool's semantics. Use `findings` as the outcome when a run returned findings and record their fingerprints in `finding_refs`, including findings you later refute. A check or review may record `PASS` with a `findings` outcome when every referenced finding is refuted, resolved, or non-blocking. Keep the raw outcome and exit code as emitted. A confirmed blocking finding still fails readiness and an unverified blocking finding still leaves it incomplete, whatever the check status says. Record infrastructure errors as `INCOMPLETE` with the `error` outcome.

Place coverage on each reviewer record. A `PASS` review means the reviewer finished; findings are tracked separately. Primary reviews must cover every changed path. Completed independent reviews must collectively cover every path and boundary pair in the plan's `independent_boundaries`. Record an evidence reference for each pair. When a high-risk surface is added explicitly, all changed paths are in its independent scope. Explicit high risk or a trusted `high_risk_paths` rule adds the applicable paths under `change-wide`. An omitted path, path-only claim for a required boundary, or incomplete review cannot substitute for a completed review of that pair.

Use `verify` without `--strict` while drafting. A `PASS` in this mode means the report is internally consistent and fresh. Its output says `verification.mode: consistency-only` and `execution_evidence: unauthenticated`.

For a pre-PR gate, require a trusted policy digest and external attestation digest passed by an operator or protected workflow. When a registry is used, pin it too.

```sh
python /path/to/verify-report.py verify /tmp/review-report.json --strict --scope committed --base origin/dev --candidate HEAD \
  --profile /trusted/review-policy.json --policy-sha256 "$TRUSTED_POLICY_SHA256" \
  --attestation /trusted/review-attestation.json --attestation-sha256 "$TRUSTED_ATTESTATION_SHA256" \
  --registry /trusted/known-findings.json --registry-sha256 "$TRUSTED_REGISTRY_SHA256"
```

Exit `0` means the report supports `PASS` in the selected mode. Exit `1` means a valid `FAIL` or `INCOMPLETE` report. Exit `2` means invalid input, stale evidence, a trust mismatch, or an inconsistent verdict. Optional failed or incomplete checks remain visible in `optional_check_failures`. Confirmed material findings block even when the detecting check was optional. Unverified material findings leave readiness incomplete. A security finding of medium severity or higher is material. An explicit blocking flag also makes a finding material.

V2.1 accepts report version 2. Regenerate V2 plans and convert old reports using the new schema. Existing version 1 finding registries remain readable.

## Persist findings

Give each root cause its own stable `rule`, repo-relative `path`, and `symbol` or policy name. Use `fingerprint <rule> <path> <symbol>` to compute its ID. Changing a line, title, or reviewer keeps that ID. If a rename changes the fingerprint, link both IDs in the evidence and resolve the former entry after verification. Model or scanner disagreement does not close an entry on its own.

Create a trusted registry with `{"version":1,"findings":[]}`. `registry <report> ... --registry <previous>` emits a merged registry to stdout after validating the report against the current plan. Write it to a separate file first, inspect changes, then replace the prior registry. Never redirect output over the input registry. Omission of any still-open entry makes readiness incomplete. Recheck prior open findings against the current candidate. Use `resolved` or `refuted` with evidence when closure is justified.

## Authenticate evidence outside the verifier

Have the trusted producer authenticate the reviewer or check runner, check the evidence artifacts and their hashes, and compare the complete results, coverage, and finding inventory to the report. The resulting attestation has the following fields:

| Field | Value |
| --- | --- |
| `version` | `1` |
| `issuer` | Identity of the trusted producer |
| `plan_id` | ID of the strict plan |
| `report_sha256` | SHA-256 of the exact report bytes |
| `registry_sha256` | SHA-256 of the registry used, or `null` |
| `verified_runs` | The exact set of execution references in the report |

Strict mode checks these bindings and reports `execution_evidence: externally-attested`. It never fetches artifacts, authenticates identities itself, or proves that a producer evaluated the artifacts correctly. A SHA-256 protects integrity only when its expected value arrives through a trusted channel. Do not derive expected digests from candidate-provided files or metadata. Use verified CI outputs, a trusted operator, or an existing signature verification step to establish provenance. Keep the verifier itself outside candidate control for a required check. Human merge approvals remain part of the project's policy. [GitHub required checks](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#require-status-checks-to-pass-before-merging)
