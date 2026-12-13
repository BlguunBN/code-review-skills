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
