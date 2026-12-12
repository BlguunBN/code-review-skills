# Review benchmark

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
