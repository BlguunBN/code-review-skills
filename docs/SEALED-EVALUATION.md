# Sealed evaluation custody

The sealed holdout key, labels, trial manifests and scored artifacts are
operator-only material. They must live in a separate OS account or isolated
operator environment outside the repository, reviewer jobs, worker mount
allowlists and shared history databases. Never commit, print, or mount sealed
truth material into reviewer or worker environments.

The committed catalog is development-only (30 families, 150 cases). The
initial serious holdout threshold is 30 independent sealed families (150
cases: 120 defects and 30 clean controls), evaluated only by an operator with
private custody. `evals/v5_release.py` requires custody evidence
(`sealed_manifest_sha256`, `operator`, `environment`) before setting context
or quality claims; `--trial` re-scores a frozen A5 trial directory outside the
candidate repository and rejects fixture rows or incomplete matrices. Raw
sealed material stays outside CI; CI runs only the 60-row fixture dry run.


Committed sealed stand-in fixtures are repetitive interface/custody tests,
not the private holdout and not evidence of detection diversity. The real
sealed trial requires independently authored families under operator custody.
