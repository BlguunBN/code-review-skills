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
