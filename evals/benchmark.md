# Review benchmark

## V2.1 multi-file pilot

The [Git fixtures](fixtures/git-cases.json) create four independent repos with pinned baseline commits and real multi-file diffs. The cases include misleading authorization and lifecycle checks, older queued data crossing a rollout, and two clean controls with an unchanged tenant-bound store or stable retry key. Reviewers receive the contract, patch, and candidate source, including unchanged policy and caller files. Keep the [answer key](expected-findings/git-cases.json) withheld. The pilot was source-only. No fixture code or live application was run.

```sh
python evals/prepare_git_cases.py /tmp/fresh-git-pilot
python evals/score.py scored.json --key evals/expected-findings/git-cases.json
python evals/record_codex_usage.py /path/to/single-turn-trace.jsonl
```

Use a fresh destination for each run and compare `manifest.json` before handing over the inputs. Ask the reviewer to assign findings to changed paths and lines, explain impact, and leave uncertainty separate. The operator compares the root causes to the frozen key before scoring. The matching pilot manifest SHA-256 was `b4ec312a3102c9ec24fedd04a4d1f6954f8c057c916c1b64eeecccd1158b4a05`.

### Measured results

Two new Codex `gpt-6.2-sol` sessions used the same input corpus. One read the V2 skill at `f71ab0f` and the other read the V2.1 working copy. Timings are from the provider's task start and completion events, inclusive of tool waits within each turn. Token counts are the final counters for each isolated session. Cached input is included in total input.

| Skill | Cases | Confirmed findings | False positives | Wall s | Input | Cached input | Output | Total | Actual billed USD |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| V2 | 4 | 3 / 3 | 0 | 57.983 | 213,503 | 191,872 | 1,310 | 214,813 | Unavailable |
| V2.1 | 4 | 3 / 3 | 0 | 56.149 | 187,840 | 174,080 | 1,374 | 189,214 | Unavailable |

The sessions used a subscription and their traces contained no per-run billing amount. The collector records `billed_usd: null` unless a run-specific actual amount and billing reference are supplied. It does not convert token counts to a bill. One run per condition gives no basis for a speed, cost, or accuracy ranking. The separate gate regressions cover policy, attestation, and independent coverage enforcement.

## V2 summary corpus

The [34 synthetic cases](fixtures/cases.json) cover access control (5), database policies (4), functional behavior (4), requirements (4), performance (3), architecture (3), supply-chain boundaries (3), and clean controls (8). Each case supplies the intended contract and before/after behavior. The [answer key](expected-findings/cases.json) defines one distinct root cause for each positive case. These are source-review cases for synthetic behavior. They need no deployment, credentials, or external system.

## Reproduce

Give each reviewer only the same `cases.json` and the selected skill or adapter. Keep the answer key separate. Ask for each reviewed case ID and a short finding for each distinct root cause, with clean cases empty. Review results against the frozen key and adjudicate by behavior and impact. Map each confirmed match to its known finding ID. Assign separate IDs for extra confirmed findings or false positives and record the adjudication. Keep unverified leads separate from claimed findings. The scorer treats unmatched IDs as false positives for this closed corpus. A valid additional finding should prompt a documented key correction before new comparisons.

```json
{
  "reviewed": ["R01", "R04"],
  "findings": [{"case": "R01", "finding": "workspace-membership"}]
}
```

Run `python evals/score.py scored.json`. Compare scores only for the same set of reviewed cases. Verify the verifier separately with `python -m unittest discover -s evals -v`. For a stronger future comparison, use code and diffs instead of summarized cases, keep the model and budget stable, repeat every condition, and collect actual wall time, provider usage, and cost. Count findings the reviewer confirmed, missed, and marked uncertain.

## First V2 run

Three fresh Codex host sessions reviewed the exact same 34 cases. The V1 and V2 sessions received their respective skill copies. The plain session received only the review request. One operator checked every returned root cause against the key. The fixture SHA-256 was `fdee1587bfc26069aebd5f304777e16bf72260a22076e46956cb4811a9c1de43`.

| Condition | Cases read | Confirmed seeded findings | False positives | Missed high or critical |
| --- | ---: | ---: | ---: | ---: |
| Plain Codex review | 34 | 26 / 26 | 0 | 0 |
| Codex with V1 | 34 | 26 / 26 | 0 | 0 |
| Codex with V2 | 34 | 26 / 26 | 0 | 0 |

All three reached the ceiling on this corpus. This result checks that the new guidance preserved performance on these cases. It gives no evidence of a detection gain. The measured improvements are the executable gate's rejection of stale evidence, unverified blocking findings, missing required checks, and incomplete high-risk review. The corpus has high-severity cases and no critical-labeled case.

Trail of Bits plus Deepsec, hosted reviewers, and non-Codex hosts were not run on this corpus. Runtime, model tokens, and cost were not captured. The provider integrations remain optional and should be compared with this fixture before adoption. The regression tests exercise the JSON verifier with real temporary Git repos independently of reviewer detection.

## V5 synthetic paired evaluation

The V5 scorer is an operator-only, local tool. It does not call reviewers or providers. Keep trial.json, ledger.json, labels.json, key.json, and the generated summary.json in the private trial directory. Do not mount key.json or the labels to a reviewer.

Run: python evals/v5_metrics.py /private/trial --arm full --seed 17

The command reads the frozen A3 trial, the complete assignment ledger, A4 raw adjudication decisions, and the operator key. The key envelope is {"schema_version":1,"inventory":[...]}. Each inventory row has id, family, split, and nullable truth; rows are sorted by id. Its compact sorted-key JSON SHA-256 must equal trial.json.source_inventory_sha256. The ledger and labels must each contain exactly one row for every inventory case and each of plain, context, and full. Each measured ledger row carries its arm identity and prompt_sha256 receipt; both must equal the frozen identity and prompt hash for that arm in trial.json. Offline fixtures have no prompt receipt and stay incomparable. Labels are rows of {"case_id":"<case-id>","arm":"<arm>","decisions":[...]}. The scorer calls A4 classify() on each decision list and joins the resulting counts by case and arm. Missing or extra cases, repeated assignments, a changed key digest, unresolved adjudications, or incomparable pairs cannot produce a quality claim. The output file is create-only.

The summaries are sealed holdout results. development_summaries are descriptive and never support an inferential claim. Packet stats (`pack_with_stats`: byte estimate, excerpts, edges, omissions by reason, dropped items, graph coverage) are deterministic and reported separately from packet identity; benchmark summaries report token usage per arm from ledger receipts and context relevance from the ground-truth fixtures. The scorer reports context-versus-plain and full-versus-plain independently, regardless of which contrast is selected with --arm.

Recall uses all assigned positive cases as its denominator; only completed true-positive detections count in its numerator. Timeouts, errors, incomplete reviews, and missing rows remain zero-detection assigned cases. The primary endpoint is localized completed high and critical detections divided by all assigned high and critical defects. Precision uses all adjudicated unique true and false roots, including claims from partial outputs. Duplicate share counts repeated findings separately. A clean false-block rate uses observed gate outcomes on clean controls; its target is unknown unless every assigned clean control has an observed gate result.

Completion is completed rows divided by assigned rows. Severity and cross-file recall use their assigned strata as denominators; severity recall counts completed true-positive findings whose reported severity matches the operator key. Localization among true positives divides correctly located published detections by accepted true positives. Wall time reports measured p50 and nearest-rank p95 with the measured and assigned row counts. Input tokens, output tokens, combined tokens, and actual cost report measured-row coverage; unknown cost stays unknown and is never estimated from tokens.

Each contrast resamples whole sealed families (initial holdout minimum 30 families; committed catalog supports 30 development + 30 sealed slots) with replacement 10,000 times using the supplied seed. The 95% percentile interval uses sorted bootstrap values at indices 249 and 9749. A contrast is allowed only with at least 30 sealed families, all required strata, exact case/arm coverage, resolved labels, comparable pairs, a positive primary effect, an interval lower bound above zero, and no precision regression. Design point targets are reported separately: critical recall 85%, high recall 80%, precision 85%, localization 90%, cross-file recall 70%, clean false blocks at most 5%, completion 95%, and duplicate share at most 10%. Thirty holdout controls still cannot establish a precise population false-block rate below 5%. Do not tune prompts, thresholds, or routing against sealed results.

This scorer implementation is not itself a measured detection result. Publish actual trial counts, denominators, intervals, missing usage, and limitations before making a quality or competitive claim.

### V5 release evaluation (offline dry run)

`python evals/v5_release.py --fixture` emits the synthetic A3 60-row
ledger (20 cases x plain/context/full arms on identical snapshots) and
the independent `preview_ready`, `hostile_ready`, `context_claim`, and
`quality_claim` booleans plus explicit labels from `release_status`.
Fixture output is always `FIXTURE_VALIDATED` with hostile/quality pending,
never `RELEASE_QUALIFIED`. `--trial PATH` consumes an evidence JSON with
`trial_dir` naming a frozen A5 trial directory and derives sealed counts,
summaries, and both paired contrasts by re-running the A5 scorer; fixture
rows and incomplete matrices are rejected. Only a sealed-trial with all
gates and no missing reasons emits `RELEASE_QUALIFIED`. A fixture pass is
never evidence: all live claims stay false until
sealed-only results, all eight A5 metric targets are present and met,
required per-backend/per-language qualifications are fresh, a structured
qualified graph covers the required languages, budget parity holds across
arms, the distinct-model profile is satisfied, and each paired contrast
has a positive effect with a 95% family-clustered interval lower bound
above zero and no precision regression. `preview_ready` requires a
complete preview status and 64-hex packet digest and stays independent of
`context_claim` and `quality_claim`; `context_claim` requires the context
arm summary and contrast but not the graph, while `quality_claim` also
requires the qualified graph and full arm summary/contrast. The eight
design point targets are reported as thresholds; meeting a threshold in a
fixture dry run is not a measured result.
