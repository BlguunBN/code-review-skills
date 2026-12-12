# Deepsec source review

Use Deepsec for defensive review of source code. Limit the run to source inspection and remediation findings. Select an approved workflow with no active probing, exploit reproduction, or automated edits. Apply the [review protocol](review-protocol.md) to its findings and coverage.

1. Use the project's approved Deepsec installation and provider. Check the installed version's help or bundled docs for supported flags. Use a trusted config and an isolated execution environment with only the approved source snapshot and credentials required for the provider. Keep production credentials and real user data out of the review. An unavailable installation or unapproved provider blocks the Deepsec run. Continue with direct source review and report the gap. Installing Deepsec, initializing a project, and changing provider or upload settings are separate tasks.
2. Use the installed CLI, such as `pnpm exec deepsec` from the configured `.deepsec` directory. Select the smallest authorized scope.

   | Review scope | Command arguments |
   | --- | --- |
   | PR or branch | `process --diff <merge-base-sha>` with the scanned checkout at the exact candidate, free of unrelated working-tree changes. Resolve the merge base from the actual PR target. |
   | Specific files or a targeted audit | `process --files-from <approved-path-list>` using repository-relative paths inside the configured project root. Prefer this for mixed working trees or sensitive path exclusions. |
   | Staged or working-tree changes | Use `process --diff-staged` or `process --diff-working` only when the selected files and their on-disk contents match the authorized snapshot. Working-tree mode includes untracked files. |

   Check selected paths and report applicable files omitted by Deepsec's filters. Keep run artifacts private. A full-repository scan needs an explicit audit request.

3. Record the tool version, reviewed snapshot, run ID where available, findings, and uncovered files. In diff mode, a zero exit code means this run produced no new findings. Check run completion and coverage, and carry forward earlier unresolved findings that still apply. Verify each material candidate against the source before reporting it as confirmed. Mark missing or partial Deepsec evidence **INCOMPLETE** when the check was requested or required. If an optional run is unavailable, report it as skipped and name the coverage gap.

References

- [Deepsec PR mode](https://github.com/vercel-labs/deepsec/blob/main/docs/reviewing-changes.md)
- [Run records and finding history](https://github.com/vercel-labs/deepsec/blob/main/docs/data-layout.md)
- [Deepsec execution and provider model](https://github.com/vercel-labs/deepsec#security-model-of-deepsec-itself)
