# Deep review protocol

## Establish the review scope

1. Record the base and candidate before reviewing. For a PR, use the actual target, merge base, and head SHA. For a local review, identify the committed baseline and the in-scope staged, unstaged, and new files. For a staged-only review, inspect blobs from the index and run checks on a matching copy. If checks run on different working-tree contents, identify that evidence as working-tree only. Review a supplied patch as a bounded snapshot and identify missing context.
2. Read the change intent from the request, PR description, or spec. Inventory the changed paths. Group related changes by behavior, such as a caller, its shared helper, and its tests. Start from changed hunks and read the nearby contracts and callers needed to assess their effects. Track omitted or unread paths and why, including generated or binary files when they matter to the change.
3. Classify the surfaces and identify required checks. Record which ran, their results, and the snapshot each result covers. For PR readiness, use the [pre-PR gate](pre-pr-gate.md). Ask for or gather missing context only as needed to resolve a finding or complete the requested review.
4. Name the material behavior paths and boundaries the verdict depends on. Record a source or test anchor for each one examined and a reason for each material gap. Check unchanged callers and enforcement points when they determine the changed behavior. If a tool filters out tests, inspect the tests that define or verify the changed behavior directly. Reviewer agreement alone gives no additional coverage.

## Verify the candidates

- Treat scanner output and model findings as leads. Read the cited source on the correct side of the diff. Verify line numbers and quotations against the snapshot. For removals, anchor to the removed code or its consequence in the surviving code.
- Trace from a real entry point or caller through the changed behavior. Identify the triggering input or state, the contract it violates, and the observable impact. Check for an existing guard, a contradictory test, or the same behavior at the base. Label source reasoning and observed test results accurately.
- Resolve imported alerts as confirmed, refuted, or unverified. A bad quote invalidates that evidence. A claim supported by a different source location can still be confirmed using the correct evidence. Merge duplicates by root cause while preserving useful evidence and impacts. Carry open findings forward using stable fingerprints. Mark a known issue resolved only after checking its fix on the new snapshot.

## Report readiness

Lead with the verdict and the reviewed snapshot. Use **FAIL** for a confirmed blocker or failed required check. Use **INCOMPLETE** when required evidence is missing, unavailable, stale, or truncated. Use **PASS** when the reviewed scope is complete, required checks pass, and there are no blockers. Mark inapplicable checks **NOT_REQUIRED**. Report optional failures separately and retain their material findings. A verdict covers only the reported scope. A consistency-only pass is not a strict pre-PR decision.

- Apply the repository's blocking policy first. If it is silent, block on a confirmed security boundary violation, material regression, data integrity risk, or unmet required behavior. Report maintainability suggestions as advisory unless their impact or policy makes them blocking. Name the reason a finding blocks the change.
- List confirmed findings by severity. Give the changed file and line, triggering condition, impact, and smallest remedy or regression test. Cite unchanged source as supporting context when it explains the impact.
- Record what each reviewer inspected, including which paths and boundaries the independent reviewer checked. If upstream analysis stopped early, name the gap and say whether other review covered it. Keep this information even when a confirmed blocker already makes the verdict FAIL. High-risk PR readiness requires independent coverage of every planned high-risk boundary and path. Mark missing coverage INCOMPLETE unless a confirmed blocker makes the verdict FAIL.
- Bind approval evidence to the reviewed snapshot. A prior green result proves the earlier revision passed. After edits, reassess affected findings and rerun required checks for the new candidate where authorized.

Example: A retry-count change can pass lint while an unchanged worker exposes an off-by-one. Anchor the finding to the changed limit, cite the worker loop to explain the extra attempt, and request a test at that limit. Report any required worker-suite result from a previous head as stale.

## Upstream references

- Related-file grouping and comment filtering in [Alibaba Open Code Review](https://github.com/alibaba/open-code-review/blob/d924178d2637413fbf924d138922a59a778c2c5a/pages/src/content/docs/en/architecture.md).
- Staged candidate verification and explicit coverage in [OpenQodex's stages](https://github.com/openqodex/openqodex/blob/beec7519c2cc1c03bcb10d1657a06e98c3dff3f8/packages/review/src/stages.ts) and [review result](https://github.com/openqodex/openqodex/blob/beec7519c2cc1c03bcb10d1657a06e98c3dff3f8/packages/review/src/review-change.ts).
