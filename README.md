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

For pre-PR readiness, use [strict mode](skills/code-quality-gate/references/pre-pr-gate.md) with a trusted policy digest and an external execution attestation. The verifier binds a [structured report](skills/code-quality-gate/schemas/review-report.json) to its current Git snapshot and checks independent coverage across high-risk boundaries and paths. Consistency mode remains available to inspect draft evidence. See the [security review guide](skills/code-quality-gate/references/security-review.md) and [reviewer adapters](skills/code-quality-gate/references/independent-review.md) for optional inputs. Repository tools and policies govern which checks to run and which providers may receive files.

## V3 executable gate

The unified CLI in [`scripts/review.py`](skills/code-quality-gate/scripts/review.py) runs tool discovery, a pinned plan, deterministic scanners, and optional reviewer adapters, then assembles a report for the unchanged verifier. It needs only Python 3.11+, Git, and whichever scanner binaries the active profile requires.

```powershell
python skills/code-quality-gate/scripts/review.py preflight --repo .
python skills/code-quality-gate/scripts/review.py run --repo . --profile my-profile.json --run-dir .review-gate/run1
python skills/code-quality-gate/scripts/review.py triage --run-dir .review-gate/run1 --fingerprint <fingerprint-prefix> --state refuted --reason "test evidence"
python skills/code-quality-gate/scripts/review.py verify --run-dir .review-gate/run1 --repo .
```

Scanner adapters exist for Gitleaks, OSV-Scanner, Semgrep, Zizmor, and Supabase `db lint`. OpenQodex runs as an independent reviewer when installed. Trail of Bits skills and Deepsec stay operator-driven handoffs through the `handoff` command. Deepsec never runs without an explicit `--authorize-deepsec` flag.

For a strict verdict, an operator outside the implementation agent runs [`scripts/attest-report.py`](skills/code-quality-gate/scripts/attest-report.py) on the report and run directory, then verification consumes the attestation. See [the V3 plan](docs/V3-PLAN.md) and [migration notes](docs/MIGRATION-V2.1-V3.md). Supabase and PostgreSQL changes follow the [security reference](skills/code-quality-gate/references/supabase-postgres-security.md).

## V4 agent-native CLI

Install the `reviewgate` command from the checkout. A wheel install (`pip install .`) is supported and bundles the skill scripts as data files under the install prefix. An editable install (`pip install -e .`) also works and keeps the skill scripts reachable from the checkout. Direct Python invocation of the scripts also works.

```powershell
pip install -e .
reviewgate doctor
reviewgate init
reviewgate review --mode standard
reviewgate pre-pr --repo . --run-dir /trusted/run1 --profile /trusted/policy.json --policy-sha256 "$POLICY_SHA" --config /trusted/tools.json --config-sha256 "$CONFIG_SHA"
reviewgate verify --run-dir .review-gate/run1
```

Direct Python invocation stays available as a fallback. Add `--json` to any command for a stable machine envelope with verdict, missing checks, coverage gaps, and next actions. Stdout carries only the envelope. Diagnostics go to stderr.

`doctor` never installs software. `init` writes a proposed config only when none exists. Mark a config trusted only after an operator reviews it. Keep the trusted policy outside candidate control for strict mode.

`pre-pr` always runs in strict mode. Strict runs now require an explicit operator config. Pin its bytes or place it under an external `REVIEWGATE_TRUSTED_CONFIG` directory. See the [input and resume rules](docs/SECURITY-MODEL.md#strict-execution-inputs) before upgrading. A run without a pinned external attestation cannot return verified PASS.

Troubleshooting starts with `reviewgate doctor`. Missing scanners produce explicit INCOMPLETE results instead of silent passes. See the [security model](docs/SECURITY-MODEL.md), [host compatibility](docs/AGENT-HOSTS.md), and [V4 migration notes](docs/MIGRATION-V3.1-V4.md).

Example AGENTS.md snippet for application repositories:

```markdown
Before opening a normal pull request, invoke the code-quality-gate skill and run the strict pre-PR check. Report INCOMPLETE honestly when evidence is missing. Never claim PASS without trusted attestation.
```

## Verify and evaluate

Run `python -m unittest discover -s evals -v` for the regression tests. The [GitHub Actions workflow](.github/workflows/regressions.yml) runs the same suite on Python 3.11 on Windows and Ubuntu. See the [benchmark](evals/benchmark.md) for the multi-file Git cases, scoring, measured token use, and timing. The V5 release dry run (`python evals/v5_release.py --fixture`) emits a 60-row fixture ledger with every live claim false; fixture output is not a measured result.

## Attribution

`code-review` and `codebase-design` come from [Matt Pocock's skills repository](https://github.com/mattpocock/skills) under its [MIT license](LICENSES/Matt-Pocock-MIT.txt). This repository adapts the former to pinned commits and portable spec lookup. `code-quality-gate` and this repository's other original material have no separate license grant recorded. Trail of Bits and other optional integrations use their upstream packages and terms.
