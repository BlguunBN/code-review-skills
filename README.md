# Code Review Skills

Agent skills for reviewing code changes, checking security boundaries, and assessing codebase design.

| Skill | Use it for |
| --- | --- |
| [`code-quality-gate`](skills/code-quality-gate/SKILL.md) | Pick a review depth, verify the exact snapshot, and report PR readiness. Includes a defensive security guide and scoped Deepsec guidance. |
| [`code-review`](skills/code-review/SKILL.md) | Review a committed diff against repository standards and the originating spec. |
| [`codebase-design`](skills/codebase-design/SKILL.md) | Assess module interfaces, seams, and testability during a codebase or subsystem audit. |

## Install

Clone the repository and copy the three folders under `skills/` into your agent's skill directory. Keep the folders together so the relative links resolve. The skills are Markdown. The optional executable gate requires Python 3.11+ and Git and needs no Python packages. Compare any already installed skills before replacing them.

| Host | Example installation | Independent review |
| --- | --- | --- |
| Codex | Project `.agents/skills` or user `~/.agents/skills` | Use a permitted read-only subagent or a separate reviewer session. [Codex skills](https://developers.openai.com/codex/skills/) |
| Antigravity | Project `.agents/skills` or the configured user skills directory | Use a separate reviewing session or approved tool when available. Remote sessions need repo or uploaded skill copies. [Antigravity skills](https://antigravity.google/docs/skills/) |
| OpenCode | Project `.opencode/skills` or user `~/.config/opencode/skills` | Use a separately tasked subagent with read-only permissions when permitted. [OpenCode skills](https://opencode.ai/docs/skills/), [OpenCode agents](https://opencode.ai/docs/agents/) |

Hosts can perform direct reviews with local file access. A host without an independent reviewer can still gather evidence and report findings. Its high-risk readiness report remains incomplete until a separate reviewer supplies evidence.

## Use

- `Use $code-quality-gate in FAST mode to inspect this change.`
- `Use $code-quality-gate in DEEP mode to review this PR for access control and data integrity. Report findings only.`
- `Use $code-quality-gate in ARCHITECTURE mode to review the notification subsystem and rank the changes by impact and risk.`

For pre-PR readiness, run the [pre-PR gate](skills/code-quality-gate/references/pre-pr-gate.md). It recomputes the snapshot, routes risk using a [project profile](skills/code-quality-gate/references/tool-routing.md#project-profile), and validates a [structured report](skills/code-quality-gate/schemas/review-report.json). See the [security review guide](skills/code-quality-gate/references/security-review.md) and [reviewer adapters](skills/code-quality-gate/references/independent-review.md) for optional inputs. Repository tools and policies govern which checks to run and which providers may receive files.

## Verify and evaluate

Run `python -m unittest discover -s evals -v` for the gate's regression tests. See the [benchmark](evals/benchmark.md) for synthetic review cases, scoring, and measured limitations.

## Attribution

`code-review` and `codebase-design` come from [Matt Pocock's skills repository](https://github.com/mattpocock/skills) under its [MIT license](LICENSES/Matt-Pocock-MIT.txt). This repository adapts the former to pinned commits and portable spec lookup. `code-quality-gate` and this repository's other original material have no separate license grant recorded. Trail of Bits and other optional integrations use their upstream packages and terms.
