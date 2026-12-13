# Migration from V3.1 to V4

## Preserved

- The verifier entry point `verify-report.py` is unchanged as an independent check.
- Report schema v2 stays valid. New fields are optional.
- Existing finding registries keep working. Occurrence state fields are optional.
- Direct Python invocation of `review.py` keeps working.

## Changed behavior

- Boundary coverage credit no longer infers boundaries from reviewed files. Reviewers must supply explicit coverage records per boundary. Reports that relied on inference now return INCOMPLETE until records exist.
- Secret scan uses dir mode for staged and working scopes. Git mode remains for committed scope.
- Workspace integrity is re-verified after material executions. Source modifying tools invalidate the run.
- Attester gained `--trusted-reviewers` and `--override-log`. Both are optional.

## New surface

- Commands `doctor`, `init`, `status`, `findings`, `report` plus aliases `review`, `resume`, `pre-pr`, `audit`.
- `--json` envelope output on all commands.
- Occurrence-level triage with `--occurrence` on the `triage` command.
- `reviewgate` packaging through `pyproject.toml`. Editable install recommended.

## Upgrade steps

1. Pull the new branch or release.
2. Run `reviewgate doctor` and fix missing prerequisites.
3. Run `reviewgate init` once per repository if no config exists.
4. Move the trusted policy outside candidate control for strict mode.
5. Re-run the suite with `python -m unittest discover -s evals`.
