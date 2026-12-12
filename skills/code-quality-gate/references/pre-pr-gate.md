# Verify pre-PR readiness

The gate requires Python 3.11+ and Git. Call [the verifier](../scripts/verify-report.py) by its installed path from the repo you are reviewing. It reads local Git and JSON, writes its result to stdout, and runs no checks or agents.

## Capture one review plan

```sh
python /path/to/verify-report.py plan --scope committed --base origin/dev --candidate HEAD --profile /trusted/review-policy.json
```

Use the actual PR target. `committed` resolves the target, merge base, and candidate commits. Read those Git objects with `git --no-replace-objects` or use a detached read-only checkout with replacement refs disabled. For a standard branch review, verify with the current branch head and target so movement invalidates the plan. Pin refs to immutable SHAs inside reviewer briefs.

- `staged` identifies the index and committed base. Use a fresh local directory populated from the index, for example with `git checkout-index --all --prefix=<absolute-directory-with-trailing-slash>`, and check for checkout filters that transform files. Read index blobs directly for exact file contents. Keep unstaged contents out of this review.
- `working` includes tracked file contents, index state, deletions, and nonignored new files. Copy the intended candidate to an isolated directory while no one is editing the source, then rerun `plan` in the original checkout and compare IDs. Review the staged and unstaged layers using the captured index and on-disk versions. Needed ignored files require an explicit separately verified check. Use committed scope for submodules, sparse checkouts, or tracked files marked assume-unchanged.
- Put transcripts, reports, and copied snapshots outside the repository or in already ignored paths. Creating an untracked report inside working scope changes the candidate. Recalculate the plan before handing off and again after verification. Discard evidence for a changed snapshot.
- Use `--surface` for trust boundaries established by source that the path classifier cannot infer. Use `--min-risk high` to raise risk explicitly. Use the same arguments for planning, verifying, and registry updates.

## Record evidence and run the gate

Use [the JSON schema](../schemas/review-report.json). Copy `snapshot_id` and `plan_id` from `plan`. Each check and review carries the same `snapshot_id` and a nonempty evidence reference. Give each reviewer a distinct ID. `PASS` on a reviewer record means the review finished, with its concerns collected in `findings`. Record each changed path in `coverage`, including deletions. A required path with an omitted or missing review blocks readiness. See the [review protocol](review-protocol.md) for finding and verdict rules.

```sh
python /path/to/verify-report.py verify /tmp/review-report.json --scope committed --base origin/dev --candidate HEAD --profile /trusted/review-policy.json --registry /trusted/known-findings.json
```

Exit status `0` means current report and required evidence support `PASS`. Exit `1` means a valid `FAIL` or `INCOMPLETE` report. Exit `2` means invalid input, stale evidence, policy mismatch, or an inconsistent verdict. High-risk readiness always requires an independent review. Required checks come from the trusted profile. A profile can require a registry. A repository without a profile should still run and report its documented checks.

## Persist findings

Give each root cause its own stable `rule`, repo-relative `path`, and `symbol` or policy name. Use `fingerprint <rule> <path> <symbol>` to compute its ID. Changing a line, title, or reviewer keeps that ID. If a rename changes the fingerprint, link both IDs in the evidence and resolve the former entry after verification. Model or scanner disagreement does not close an entry on its own.

Create a trusted registry with `{"version":1,"findings":[]}`. `registry <report> ... --registry <previous>` emits a merged registry to stdout after validating the report against the current plan. Write it to a separate file first, inspect changes, then replace the prior registry. Never redirect output over the input registry. Omission of any still-open entry makes readiness incomplete. Recheck prior open findings against the current candidate. Use `resolved` or `refuted` with evidence when closure is justified.

## Trust the inputs before enforcing the output

The verifier checks structure, consistency, current Git content, required checks, independence records, and persisted findings. It cannot authenticate a reviewer, establish that quoted evidence is true, or prevent a producer from fabricating a report. Run readiness checks with a trusted copy of the script, profile, registry, and required-evidence producers. A candidate-controlled verifier, registry, or report alone is insufficient for adversarial CI. Publish a required GitHub check only from your trusted job or app. Keep human merge approvals under the project's existing policy. [GitHub required checks](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets#require-status-checks-to-pass-before-merging)
