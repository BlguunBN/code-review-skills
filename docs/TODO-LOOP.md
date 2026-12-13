# Todo loop

One item at a time. Deep focus. Close on evidence only. Then next.

State lives in evals/loop_state.json. Runner is evals/loop.py.

## Commands

- python evals/loop.py status — list every item and state.
- python evals/loop.py next — show in-progress item, else first pending.
- python evals/loop.py claim RG-009 — start the single active item.
- python evals/loop.py done RG-009 --evidence "..." --tests "..." — close it.
- python evals/loop.py block RG-012 --reason "..." — park it on an owner decision.

## Rules

1. Exactly one item in_progress. Claim fails while another is active.
2. Close requires evidence text and test names. No evidence, no done.
3. Fix loop per item. Reproduce. Edit smallest change. Targeted tests. Full suite. Independent check.
4. Three failed repair attempts on one item. Stop. Record diagnostics in block reason.
5. Blocked items wait for owner decisions from docs/DEEP-ANALYSIS-V4.1-PLAN.md.
6. No push, merge, tag, or publish inside the loop. Approval stays separate.
7. No fabricated evidence. Benchmarks and host claims only from real runs.

## Order

Items run in loop_state.json order. Security false-PASS paths first.
RG-009, RG-010, RG-001, RG-006, RG-003, RG-008, RG-004, RG-012,
RG-005, RG-002, RG-007, RG-011.

## Source plan

docs/DEEP-ANALYSIS-V4.1-PLAN.md holds findings RG-001 to RG-012
and work packages WP-1 to WP-11.
