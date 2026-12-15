# Release plan — what remains for a full release

Baseline: main at 6ad35e7 (V4). Working branch: fix/v4.1-correctness (V4.1, uncommitted at plan time).
Rule: no push, merge, tag, or publish without explicit user approval. No fabricated evidence.

## Done already

- V4 hardened gate merged to main (6ad35e7), pushed earlier with approval.
- V4.1 correctness fixes implemented locally: pre-pr attestation gate, CLI schema parity,
  strict config trust guard, occurrence attester acceptance, AI workspace post-verification,
  Supabase schema-identity hook, partial AI output preservation.
- Linux (WSL) full suite: 83 tests OK, 2 skipped.
- Skills validate clean (all 3).

## Remaining work and evidence required

### R1. Land V4.1 (blocked on approval for push/merge)
- Commit branch locally. Done criteria: commit exists on fix/v4.1-correctness.
- Open PR to main, wait for CI (ubuntu, windows, CodeRabbit), merge, tag v4.1.0.
- Evidence: PR URL, check results, tag name. Needs user approval to push.

### R2. Full Windows suite on final code
- V4.1 assertion fix landed after the last full Windows run (1 failure, fixed, isolated rerun OK).
- Done criteria: full discover run on Windows with final code, result recorded honestly.

### R3. Live-verify uninstalled tools
Not installed at last check: semgrep, zizmor, supabase, deepsec. Their adapters rest on fakes.
- Install user-level where possible (pip/npm), record actuals including failures.
- Semgrep: synthetic repo with one rule hit, real CLI run through review.py.
- Zizmor: synthetic workflow with one finding, real CLI run.
- Supabase: version smoke only unless a local project can run without Docker credentials;
  never init/enroll cloud projects without authorization.
- Deepsec: version/help smoke only. `deepsec init` enrolls a cloud project. Forbidden without authorization.
- Extend evals/test_integration_optional.py for whatever actually installs. Run gated, report actuals.

### R4. Wheel packaging
Two wheel builds failed earlier (no local setuptools; force-include key rejected).
- Fix: ship skill tree as setuptools data-files under share/reviewgate, launcher resolves there.
- Prove: build wheel with isolation, install into an isolated venv outside the checkout,
  run `reviewgate doctor` with the checkout off the path.

### R5. Host smokes (Codex, OpenCode, Antigravity)
Binaries present earlier: codex-cli 0.177.1, opencode v2.2.5. Antigravity absent.
- Install the 3 skills into each host's skill directory.
- Run each host's own listing/discovery surface if one exists. Record exact commands and outputs.
- Mark anything not actually exercised as UNVERIFIED. Absent host stays UNTESTED.

### R6. Benchmarks
Comparisons A to H have never run. Architecture alone proves nothing.
- Deterministic subset (runnable now): prepared git cases through the framework scanners.
  Label it deterministic-only. It is not an agent comparison.
- Full A to H: needs model runs under comparable budgets. Run only if actually executed;
  otherwise record NOT RUN with the reason. Never invent numbers.

### R7. Changelog and release notes
- CHANGELOG.md entries for V4 and V4.1. Release notes drafted from git log, no invented claims.

### R8. Residual risks to state plainly at release
- Attestation proves report-to-artifact consistency plus operator trust flags.
  It does not prove tools executed unless the operator runs them.
- No fresh independent review of V4.1 until one is run this cycle.

## Order of execution

R2 and R3 installs first (long poles), then R4 wheel, R5 hosts, R6 deterministic subset,
R7 changelog, independent review of the full diff, local commit. R1 waits for approval.

## V5 release evaluation (offline)

V5 (D1-D6) is opt-in only: routing, adapters, challenge, strict attestation,
history indexing, and release evaluation stay disabled unless an operator
explicitly pins them in configuration. Nothing in V5 auto-enables from
candidate files. Migration is additive (new reserved check ids, adapter
roles, history database); rollback is a fresh run without the V5 opt-in —
do not rewrite finalized reports.

Release claims come from `python evals/v5_release.py`: `--fixture` emits a
60-row A3 dry-run ledger (20 cases x plain/context/full) with every live
claim false; `--trial PATH` reads an evidence JSON whose `trial_dir` points
at a frozen A5 trial directory (`trial.json`, `key.json`, `ledger.json`,
`labels.json`) and re-scores it through the A5 scorer, rejecting fixture
rows and incomplete or mismatched matrices with exit 2; `--live POLICY`
only validates a frozen assignment plus candidate root and approval flag
with unique JSON keys and no unknown fields — it mounts no benchmark keys
and makes no provider calls in CI. The eight design thresholds (critical
recall 85%, high recall 80%, precision 85%, duplicate share at most 10%,
localization 90%, cross-file recall 70%, clean false blocks at most 5%,
completion 95%) use the A5 summary metric names and are targets, not
measured results. `preview_ready`, `hostile_ready`, `context_claim`, and
`quality_claim` stay independent booleans; fixture success alone never
sets them. Output also carries explicit state labels
(`FIXTURE_VALIDATED`, `PREVIEW_READY`, `HOSTILE_QUALIFIED`/
`HOSTILE_QUALIFICATION_PENDING`, `CONTEXT_ESTABLISHED`/
`CONTEXT_NOT_ESTABLISHED`, `QUALITY_ESTABLISHED`/
`QUALITY_NOT_ESTABLISHED`, `RELEASE_QUALIFIED`) and `evidence_source`
(`fixture`, `sealed-trial`, `policy-only`, `operator-supplied`).
`RELEASE_QUALIFIED` is true only from an operator-supplied sealed-trial
with all gates and no missing reasons; `release_status` alone validates
operator evidence and is not an authenticated evidence source.
`preview_ready` requires complete preview status and a 64-hex packet
digest. `hostile_ready` requires fresh qualifications for every required
backend/language pair, a structured qualified graph covering the required
languages, and available controls. `context_claim` and `quality_claim`
require sealed-only results, all eight finite metrics in range, the paired
contrast (`claim_allowed`, positive effect, 95% interval lower bound above
zero, no precision regression), fresh required qualifications, budget
parity across arms, and an explicit distinct-model profile satisfied by the
trial when required; `quality_claim` additionally requires the structured
graph. `context_claim` uses the context-arm summary and
context-versus-plain contrast; `quality_claim` uses the full-arm summary and
full-versus-plain contrast. Missing or stale qualifications, missing
metrics, incomplete preview evidence, and uncovered graph languages are
reported as missing reasons, never upgraded to claims. Benchmark
provenance stays operator-only (sealed scorer, private trial/labels/key);
no commercial claims and no online work belong in the release job.
