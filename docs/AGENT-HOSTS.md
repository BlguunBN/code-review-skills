# Agent host compatibility

The skills are plain folders with a `SKILL.md` each. Any host that loads skill folders can use them. Hosts differ in discovery paths, subagent support, hooks, and permissions. Do not assume uniform capability.

## Capability matrix

| Host | Skill discovery | Invocation | Subagents | Status |
| --- | --- | --- | --- | --- |
| Codex | UNVERIFIED | UNVERIFIED | UNVERIFIED | Not checked this session |
| OpenCode | UNVERIFIED | UNVERIFIED | UNVERIFIED | Not checked this session |
| Claude Code | UNVERIFIED | UNVERIFIED | UNVERIFIED | Not checked this session |
| Antigravity | UNVERIFIED | UNVERIFIED | UNVERIFIED | Not checked this session |
| Direct Python CLI | `python skills/code-quality-gate/scripts/review.py` | Subcommands listed by `--help` | N/A | VERIFIED locally this session |
| `reviewgate` launcher | `pip install .` (wheel bundles skill assets as data files) or `pip install -e .`, then `reviewgate` | Same subcommands | N/A | VERIFIED locally this session (installed-wheel doctor smoke outside the checkout) |

UNVERIFIED means the behavior was not exercised in this release session. Verify discovery paths against your installed host version before documenting them for a team.

## Portable behavior

Everything below works without any host feature:

- `reviewgate doctor` discovers tools and prints remediation hints.
- `reviewgate init` proposes a starter config and never overwrites without `--force`.
- `reviewgate run|review|pre-pr|verify` produce verdicts and `--json` envelopes.
- The three skills load progressively. `code-quality-gate` is the primary entry point.

## Host dependent behavior

These need host support and degrade gracefully:

- Independent reviewer delegation. Without subagents, run the review directly and report the gap.
- Trail of Bits methodology. Load through the host plugin system when available. Otherwise use the `handoff` brief.
- Hooks that auto-invoke the skill. Use the AGENTS.md snippet in the README when hooks are unavailable.
