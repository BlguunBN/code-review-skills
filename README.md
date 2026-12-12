# Code Review Skills

Agent skills for reviewing code changes, checking security boundaries, and assessing codebase design.

| Skill | Use it for |
| --- | --- |
| [`code-quality-gate`](skills/code-quality-gate/SKILL.md) | Pick a review depth, verify the exact snapshot, and report PR readiness. Includes a defensive security guide and scoped Deepsec guidance. |
| [`code-review`](skills/code-review/SKILL.md) | Review a committed diff against repository standards and the originating spec. |
| [`codebase-design`](skills/codebase-design/SKILL.md) | Assess module interfaces, seams, and testability during a codebase or subsystem audit. |

## Install

Clone the repository and copy the three folders under `skills/` into your agent's skill directory. Keep the folders together so the relative links resolve. In Codex, you can use `~/.agents/skills` for personal skills or `.agents/skills` for a single project. If a skill is already installed, compare it before replacing local changes.

## Use

- `Use $code-quality-gate in FAST mode to inspect this change.`
- `Use $code-quality-gate in DEEP mode to review this PR for access control and data integrity. Report findings only.`
- `Use $code-quality-gate in ARCHITECTURE mode to review the notification subsystem and rank the changes by impact and risk.`

Deepsec and independent reviewer integrations use the tools and authorization available in the project. Follow the [security review guide](skills/code-quality-gate/references/security-review.md) and [Deepsec workflow](skills/code-quality-gate/references/deepsec.md) when applicable.

## Attribution

`code-review` and `codebase-design` come from [Matt Pocock's skills repository](https://github.com/mattpocock/skills) under its [MIT license](LICENSES/Matt-Pocock-MIT.txt). See that repository for its optional issue tracker setup. `code-quality-gate` is the personal workflow in this repository.
