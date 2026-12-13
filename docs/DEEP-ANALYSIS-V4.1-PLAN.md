# Deep analysis of V4.1 and the plan to fix every issue

Baseline commit: d483c60 on main (2026-12-13).
External input: a ChatGPT deep technical review rating the project 6.2/10.
Method: every external claim was re-checked against on-disk source at the
baseline commit. Three independent read-only verification passes covered
security, risk/benchmarks, and architecture/product claims.
Rule: nothing in this plan invents benchmark numbers, host verification, or
live tool results. Anything not measured is marked NOT RUN or UNVERIFIED.

## Executive summary

The external review is mostly right on facts and sometimes wrong on severity.
Eight of its eight findings are confirmed in substance. Two additional
false-PASS paths were found during verification that the review missed.
The benchmark ceiling claim is confirmed: the deterministic harness cannot
distinguish a plain agent from the V1/V2 gates, and no powered agent
comparison has ever run. The licensing gap is confirmed.

Severity in the review is written against an enterprise threat model.
This project is a personal, local, pre-PR gate. The same defect has
different severity in the two tiers:

- Tier L (local personal): the operator runs the gate on their own checkout,
  with their own tools and config. Candidate code is mostly the operator's.
- Tier S (shared/CI/enterprise): untrusted contributions, shared runners,
  uploaded artifacts, or reviewers who do not control the machine.

Several findings are Medium in Tier L and High in Tier S. The plan fixes
the Tier S paths that are cheap to close and documents the rest honestly
instead of pretending a local tool is a sandbox.

Root causes, in one list:

1. Execution trust is inherited, not established. Tools run with the full
   environment, candidate config can pin executables, and the launcher
   trusts an environment override.
2. Identity is forgeable. Attestation proves report-to-artifact consistency.
   The `verified_pass` envelope can be derived from a candidate-writable
   state file. Ingested executions are trusted on hash match alone.
3. Routing and coverage are syntactic. Risk comes from filename patterns.
   Coverage comes from reviewer self-reports. Neither measures meaning.
4. One 1,584-line module mixes subprocess control, scanner adapters,
   AI providers, persistence, reporting, and CLI dispatch.
5. Evidence is thin where it matters most. No powered benchmark, no
   license, no CI wheel test, no host verification. The 6.2/10 score is
   mostly this gap, not code quality.

## Claim-by-claim verdicts

### RG-001 Execution isolation is insufficient

Verdict: CONFIRMED.
Evidence: review.py:114-122 passes the process environment verbatim to
every scanner and reviewer subprocess. No allowlist, no scrubbing of
secrets, no filesystem or network confinement. Raw stdout/stderr of every
tool is stored under the run directory.
Mitigations the review missed: executions run against materialized
workspace copies, and post-execution workspace verification rejects
modified candidates (review_workspace.py). The run directory itself is
now required outside the repo for strict runs.
Severity: Medium Tier L, High Tier S. A malicious candidate config or
reviewer tool can read CI secrets from the environment.
Fix direction: environment allowlist per tool class (PATH, HOME,
tool-specific config vars), explicit scrub of secret-shaped variables,
and an opt-in confined profile documented as best-effort, never marketed
as a sandbox. A real sandbox (job objects on Windows, bubblewrap/seatbelt
elsewhere) is a separate approval-gated work package.

### RG-002 Risk routing is filename-based

Verdict: CONFIRMED.
Evidence: verify-report.py:162-196 routes by SURFACES fnmatch path
patterns plus policy `surfaces`/`high_risk_paths`. Risk is derived from
which boundaries matched (176-182). Default risk for unmatched files is
suffix-based only (.md/.txt/.po are low) at line 181. No content, churn,
authorship, or dependency analysis feeds routing.
Severity: Medium in both tiers. A risky change in an innocuous path is
routed STANDARD instead of DEEP. This is a detection-quality gap, not a
false PASS by itself, because required checks still run.
Fix direction: content-aware risk inputs that stay stdlib-only:
Python import graph via `ast`, changed-line churn from `git log`,
auth-sensitive call detection (authn/authz/eval/exec/session/crypto
symbols) as an escalation signal, and dependency-manifest change
escalation. Keep filename surfaces as a floor, never as the ceiling.

### RG-003 Attestation proves consistency, not execution

Verdict: CONFIRMED, and already admitted in docs/SECURITY-MODEL.md:26-37.
Evidence: attest-report.py recomputes report-to-artifact consistency and
binds operator acceptance flags. HMAC is emitted only under
`--require-provenance`; the verifier accepts its absence.
Severity: High Tier S, Medium Tier L. The fix is not to claim more than
the mechanism does. Strict mode must require HMAC by default, and the
docs must keep saying exactly what is and is not proven.
Fix direction: make HMAC mandatory in strict and pre-pr paths, bind the
HMAC to tool name, version, argv hash, environment allowlist hash, and
stdout hash (workspace verification already covers input integrity),
and keep the honest limitation text.

### RG-004 Supabase schema identity does not prove expected state

Verdict: CONFIRMED.
Evidence: the hook result is stored as a step field and, since V4.1, as a
raw artifact the attester rehashes. A hash of "whatever the database
returned" proves the database was asked. It does not compare against
expected tables, RLS policies, or grants.
Severity: Medium both tiers. It is a false sense of coverage on the
highest-risk surface class (database authorization).
Fix direction: operator-supplied expected-schema manifest (digest of
canonical schema dump). The hook output is compared to the manifest.
Mismatch is an error step, not a note. Migration hashing stays as an
input binding only.

### RG-005 Coverage is not semantic understanding

Verdict: CONFIRMED mechanically; PARTIAL as a defect.
Evidence: verify-report.py:381-407 grants primary/independent coverage
from coverage entries with status `reviewed`. No content check.
Mitigation: coverage records are explicit and path-bound since V4, and
partial AI output earns no credit. But "reviewed" remains a self-report.
Severity: Medium. The honest fix is to stop implying competence:
rename semantics in docs, require reviewer artifact hashes (already
bound), and add spot-check invariants (reviewed path must exist in the
snapshot, finding references must resolve). Semantic quality belongs to
benchmarks (V4.3), not to the verifier.

### RG-006 Explicit --config is not proven trusted

Verdict: CONFIRMED.
Evidence: strict mode requires an explicit `--config` path and persists
its digest. A digest proves which file was used, not who wrote it or
whether its pinned executables are the real tools. Candidate-proposed
config is now restricted (executables stripped unless the operator opts
in), which closes the worst path.
Severity: High Tier S, Medium Tier L.
Fix direction: trusted-config roots. Strict mode accepts config only
from an operator-declared directory or a hash-pinned config. The
attester gains `--require-explicit-config` enforcement (added in V4.1
review fix) and strict profiles should require it.

### RG-007 review.py monolith

Verdict: CONFIRMED with mitigation.
Evidence: review.py is 1,584 lines. Parsers and workspace handling are
already extracted (review_findings.py 439 lines, review_workspace.py
228 lines). Still mixed in review.py: subprocess control 100-137,
discovery/preflight 139-182, scanner execution 298-441, AI providers
522-630, persistence 228-296, reporting 668-733 and 1133-1337, CLI
dispatch 1346-1584.
Severity: Medium. It slows review and change, and it is why each fix
cycle risks regressions.
Fix direction: extract runners.py, scanners.py, providers.py, store.py,
reporting.py. review.py becomes CLI/orchestration only, under 400 lines.
No behavior change. All existing evals must pass unchanged.

### RG-008 reviewgate.py override and dynamic import

Verdict: CONFIRMED.
Evidence: `REVIEWGATE_SCRIPTS` is trusted unverified and loaded via
importlib (reviewgate.py:15-29, 38-41). Resolution order in the docstring
(4-8) does not match the code. The `reviewgate_assets/` branch is dead
code, never populated. A stray checkout copy shadows an installed wheel.
Severity: Medium Tier S (a poisoned environment variable becomes code
execution), Low Tier L.
Fix direction: installed `share/` resolves before checkout, dead branch
removed, docstring corrected, env override documented as trusted-input
only and ignored in strict mode unless explicitly allowed.

### RG-009 NEW Envelope self-attestation

Verdict: CONFIRMED during verification. The external review missed it.
Evidence: build_envelope derives `verified_pass` from
`state["attestation_verified"]` when it is a dict whose report_sha256
matches report.json bytes (review.py:1149-1154 as read at baseline).
state.json is candidate-writable whenever the run directory is. The
shipped forgery test only tries a boolean flag, not a forged dict.
Severity: High Tier S, Medium Tier L. This is a direct false-PASS path
against a machine-readable consumer.
Fix direction: `verified_pass` is emitted only by the invocation that
ran the verifier, or from a signed state record. Simplest correct fix:
never persist readiness; recompute it in the verifying process and print
it there. Add a regression test with a forged correct dict.

### RG-010 NEW Ingested executions trusted on hash match alone

Verdict: CONFIRMED during verification. The external review missed it.
Evidence: ingest-review accepts an execution record plus artifacts whose
hashes match. The test suite attests an empty execution `{}` into
verified_pass via `--accept-unvalidated` paths (test_cli_v4.py). Hash
match proves the artifact is the one referenced. It does not prove the
tool ran, or ran the stated version, or ran against the stated inputs.
Severity: High Tier S, Medium Tier L.
Fix direction: attestation distinguishes executed-by-gate steps from
ingested steps. Verified PASS requires either gate-executed evidence or
an explicit operator `--accept-unvalidated` naming each ingested step
(already the mechanism, but it must be mandatory, per-step, and printed
in the attestation). Remove the empty-execution attestation from the
suite or fence it behind the explicit acceptance flag with a comment
stating it is a fixture, not evidence.

### RG-011 Benchmark ceiling

Verdict: CONFIRMED.
Evidence: evals/benchmark.md records 34 cases, 26 seeded. Plain Codex,
V1, and V2 all reach 26/26. The harness measures plumbing, not detection
gain. The V2 vs V2.1 numbers are a pilot with n=1 per condition.
Severity: High for credibility. Every capability claim currently rests
on architecture, not measurement.
Fix direction: V4.3 below. Until then, docs state NOT RUN plainly.

### RG-012 Licensing

Verdict: CONFIRMED.
Evidence: no root LICENSE. README.md:77 records MIT for the Matt Pocock
skills only and no grant for original material. pyproject.toml has no
license field. Default is all-rights-reserved, which blocks reuse and
distribution despite wheel packaging.
Fix direction: owner picks a license (MIT or Apache-2.0 recommended for
a skills repo), add LICENSE, pyproject license expression, MANIFEST.in,
keep third-party notices. One-line decision, half a day of work.

## Staged fix plan

Approval gates: any new third-party dependency, any sandbox technology,
any paid model runs, Deepsec enrollment, and live Supabase database
verification require explicit user approval before work starts.

### V4.2 Security and trust hardening (P0, no new dependencies)

Files: review.py, review_findings.py, attest-report.py,
verify-report.py, reviewgate.py, docs/SECURITY-MODEL.md, evals tests.

WP-1 (RG-009) Kill envelope self-attestation.
Design: verified readiness exists only in the process that ran the
verifier. Persisted state may record `attestation_checked_at` for human
display but never drives machine readiness.
Invariants: a forged dict flag yields readiness != verified_pass.
Tests: forged-dict regression; existing forged-bool test stays.
Effort: S.

WP-2 (RG-010) Ingested execution trust levels.
Design: every execution record carries `origin: gate|ingested`.
Attestation requires per-step operator acceptance for ingested steps and
prints them. Strict profiles set `require_gate_executed: true`.
Tests: empty ingested execution alone cannot reach verified_pass;
accepted ingested execution reaches it only with the flag named.
Effort: S/M.

WP-3 (RG-001) Environment allowlist.
Design: subprocess env is built per tool class from an allowlist
(PATH, SystemRoot, HOME/USERPROFILE, tool config vars). Secret-shaped
names (KEY, TOKEN, SECRET, PASSWORD, CREDENTIAL) never pass unless the
operator config names them explicitly. Log a scrubbed env digest.
Tests: fake tool prints env; assert secrets absent, PATH present.
Effort: S.

WP-4 (RG-003) HMAC mandatory in strict paths.
Design: pre-pr and strict verify require `--require-attestation-hmac`.
Attestation HMAC covers report hash, tool versions, argv hashes, env
digest, and artifact hashes.
Tests: strict without HMAC fails; with HMAC passes; tampered artifact
fails.
Effort: S.

WP-5 (RG-006) Trusted config roots.
Design: strict mode accepts `--config` only under an operator root
(env `REVIEWGATE_TRUSTED_CONFIG` dir) or with a pinned `--config-sha256`.
Attester `--require-explicit-config` becomes default-on in strict
profiles shipped in the repo.
Tests: config outside root rejected in strict; pinned hash mismatch
rejected.
Effort: S/M.

WP-6 (RG-008) Launcher hardening.
Design: installed share/ before checkout; dead assets branch removed;
docstring matches code; env override ignored under `--strict`-equivalent
launcher flag and documented as trusted input.
Tests: decoy checkout script does not shadow installed wheel; CI wheel
build + clean-prefix install + `reviewgate doctor --json` exit 0.
Effort: S.

WP-7 (RG-004) Expected-schema manifest.
Design: operator manifest pins a digest of canonical schema dump
(tables, RLS enabled flags, policies, grants). Hook output compared;
mismatch downgrades the step to error.
Tests: fake hook returning wrong schema fails the step; matching passes.
Effort: M. Live-DB verification stays approval-gated.

WP-8 (RG-002) Content-aware risk v2 (stdlib only).
Design: `ast` import graph for Python, symbol escalation list, git
churn from `git log --numstat` for changed paths, manifest-change
escalation. Filename surfaces remain the floor. Routing decisions are
recorded with reasons in plan.json.
Tests: fixture diffs proving escalation reasons; no behavior change for
existing profile fixtures unless reasons fire.
Effort: M.

WP-9 (RG-005) Coverage honesty.
Design: docs rename "coverage" claims to "boundaries accounted for";
verifier adds spot-check invariants (paths exist in snapshot, reviewer
artifact hash present). No semantic claims anywhere.
Tests: coverage for a path outside the snapshot is rejected.
Effort: S.

WP-10 (RG-007) Module split.
Design: runners.py, scanners.py, providers.py, store.py, reporting.py
extracted verbatim. review.py < 400 lines, CLI/orchestration only.
Gate: grep shows no Popen, scanner, or provider code in review.py.
All evals pass unchanged. Effort: M/L. Do this after WP-1..WP-9 so the
split carries fixed code, not bugs.

WP-11 (RG-012) License and packaging hygiene.
Design: LICENSE file (owner decision), pyproject license expression,
MANIFEST.in with all 33 skill files, CI wheel smoke (WP-6 test).
Tests: license present in sdist and wheel; metadata shows it.
Effort: S.

Acceptance for V4.2: full Windows and Linux suites green, gated real
integration green, CI wheel smoke green, SECURITY-MODEL updated to say
exactly what changed, CHANGELOG entry. No benchmark claims.

### V4.3 Benchmark evidence (P0 for credibility, approval-gated spend)

Design: pre-registered protocol in docs/BENCHMARK-PROTOCOL.md before any
run. Paired design: same cases, same budgets, conditions A-H as in
evals/benchmark.md. Minimum n per condition set from a power sketch, not
from budget leftovers. Blind adjudication by `score.py` against hidden
expected findings. Capture tokens, wall time, and cost from tool-visible
counters only; missing counters are reported as missing.
Datasets: the 34CASE harness for plumbing, plus a harder set with
multi-file, cross-boundary defects where V2/V3.1 routing should differ
from plain. Seeded cases must not be solvable by filename alone.
Gate: user approves spend and model list first. Runs execute through
the framework CLI. Results land in docs/BENCHMARK-RESULTS.md with
confidence intervals and a NOT RUN list for anything skipped.
Effort: L. This is the only work package that can move empirical
evaluation above 3.5/10.

### V5.0 Code intelligence (P1, dependency decision required)

WP-12 Code graph ingestion.
Design: `parse_codegraph` added to PARSERS mapping graph nodes/edges to
findings and coverage, snapshot-bound like every ingest. Two sources:
operator-supplied graph JSON (no new dependency), and an optional
tree-sitter adapter (new dependency, approval required) for call/import
edges.
Tests: fixture graph ingests with stable fingerprints; out-of-plan path
rejected; adapter absence degrades to handoff text, never a silent pass.
Effort: L.

WP-13 Incremental index cache.
Design: persistent cache keyed by the existing inputs_sha256. Step
reuse across runs today is within-run only. Cache stores raw artifacts
plus step records; changed input invalidates by key construction.
Tests: fresh run-dir with same inputs reuses steps (counters unchanged);
one changed input invalidates exactly its steps. Effort: M.

WP-14 SARIF output.
Design: pure findings-to-SARIF 2.1.0 serializer in reporting.
`report --format sarif`. No upload by default.
Tests: output validates against the SARIF schema; one result per
finding occurrence. Effort: S.

### V5.1 Verification depth (P1)

WP-15 Multi-model adjudication.
Design: confirmed findings can be sent to a second-model adjudicator
with the raw evidence bundle. Adjudication is advisory; the operator
acceptance flags still govern. Cost counters recorded per adjudication.
Tests: mocked adjudicator; disagreement leaves finding unverified, never
auto-refuted. Effort: M. Model spend approval required.

WP-16 Dynamic reproduction for selected rules.
Design: for rules with a safe reproduction recipe, run the reproduction
in the confined profile from WP-3. Reproduction success upgrades a
finding to confirmed; failure leaves it unverified. Never auto-refutes.
Tests: fixture reproduction flips state as specified. Effort: L.

WP-17 Provenance receipts.
Design: per-step signed receipt (operator key): tool, version, argv
hash, env digest, input hash, stdout hash, exit code, timestamps.
Attestation binds receipts. This upgrades RG-003 from consistency to
execution evidence, contingent on the operator running the gate.
Tests: receipt forgery fails attestation; tampered stdout fails.
Effort: M.

### V6.0 Product surface (P2/P3, opt-in only)

WP-18 GitHub Checks upload (opt-in).
Design: `--upload-check` posts the validated verdict and annotations.
Default off. No token means no network call. Token never logged.
Tests: mocked HTTP asserts payload equals findings. Effort: M.

WP-19 Metrics and cost report.
Design: `report --format metrics` aggregates existing state (seconds
per step are stored today and dropped from summaries). Cost appears only
from provider-supplied actuals, else null.
Tests: sums match a state.json fixture exactly. Effort: S.

WP-20 Feedback loop notes.
Design: triage outcomes export as a tuning note (rule precision counts)
for the operator to review manually. No auto-learning, no server.
Effort: S.

Explicit non-goal: a hosted dashboard. A static HTML export from
reporting.py is the ceiling unless the owner decides otherwise.

## Scorecard: what actually moves each number

External review scores are opinion. This table states what evidence
would justify a higher score, and the ceiling without it.

| Category | Review | Moves it | Ceiling without external runs |
| --- | --- | --- | --- |
| Agent-native interface | 8.5 | Host-verified skill discovery in Codex/OpenCode, recorded commands | 8.5 (currently UNVERIFIED) |
| Orchestration | 8.5 | V4.2 module split with unchanged behavior | 9.0 |
| Policy and evidence | 8.5 | WP-2, WP-4, WP-17 provenance receipts | 9.0 |
| Documentation | 8.0 | SECURITY-MODEL rewritten per WP-9 honesty pass | 9.0 |
| Cost and infrastructure | 8.0 | WP-19 metrics with real counters | 8.5 (no spend data) |
| Security isolation | 5.0 | WP-1..WP-6, WP-7; sandbox WP is separate | 7.0 without a real sandbox |
| Maintainability | 6.0 | WP-10 split, CI wheel smoke WP-6 | 8.5 |
| Native code intelligence | 3.0 | WP-12 graph ingestion proven in V4.3 runs | 3.0 (absent) |
| Empirical evaluation | 3.5 | V4.3 powered A-H execution | 3.5 (NOT RUN is the honest score) |
| Product maturity | 3.0 | License WP-11, distribution, host verification | 5.0 without hosts |

10/10 is not achievable by code alone in three categories. Empirical
evaluation needs paid, powered runs. Product maturity needs a license,
host verification, and users. Code intelligence needs the graph work
plus benchmark proof that it helps. Anyone claiming 10/10 without those
runs is inflating.

## Order of execution

1. WP-11 license decision (owner, blocks packaging claims).
2. V4.2 in order WP-1, WP-2, WP-3, WP-4, WP-5, WP-6, WP-7, WP-8, WP-9,
   WP-11, then WP-10 split last.
3. V4.3 protocol doc, approval, then runs.
4. V5.0 WP-14 SARIF (cheap win), WP-13 cache, WP-12 graph.
5. V5.1 WP-17 receipts, WP-15 adjudication, WP-16 reproduction.
6. V6.0 WP-19 metrics, WP-18 upload, WP-20 feedback notes.

Every stage ends with the same gate: full Windows suite, Linux suite,
gated real integration, quick_validate on all skills, git diff review.
No stage merges without user approval. No stage claims numbers it did
not measure.

## Decisions needed from the owner

1. License choice (MIT recommended, Apache-2.0 if patent protection is
   wanted).
2. Sandbox technology for the confined profile, if Tier S is in scope
   (Windows Job Objects, bubblewrap, seatbelt, or containers).
3. Benchmark budget and model list for V4.3.
4. Tree-sitter dependency yes/no for WP-12.
5. Deepsec enrollment and live Supabase DB verification yes/no.
6. Whether strict profiles ship with WP-4/WP-5 defaults on.
