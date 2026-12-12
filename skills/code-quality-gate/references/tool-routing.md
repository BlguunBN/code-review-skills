# Classify review risk and route checks

Classify the affected behavior before selecting tools. Path rules in `verify-report.py plan` set a repeatable starting point. Add a surface explicitly when the code crosses a boundary the filenames do not identify. Resolve a path conflict at the higher risk. Architecture review can run alongside any risk level.

| Risk | What qualifies | Default review |
| --- | --- | --- |
| Low | Local docs or copy with no behavior, policy, or deployment impact | FAST and targeted configured checks |
| Standard | Feature, dependency or API change with a bounded contract | STANDARD with configured lint, types, and affected tests |
| High | Identity, authorization, cross-tenant access, DB policy, private data, signing or credentials, privileged CI, or a shared security invariant | DEEP with an independent review and evidence for the affected boundaries |

Run the relevant checks the project already uses. Plan emits suggestions as routing hints and enforces the profile's required check IDs. A configured equivalent can fulfill the same check. Run each check once per snapshot and reuse its evidence. For a blocker, inspect the source and affected caller before reporting. [Finding verification](review-protocol.md#verify-the-candidates)

| Surface | First evidence | Additional tool or guide |
| --- | --- | --- |
| Roles, tenant boundaries, private records | Configured authorization denial and allow tests, server enforcement and caller tracing | [Multi-tenant systems](security/multi-tenant.md). Use an independent source review for high risk. |
| Supabase or PostgreSQL policy, RPC, Storage | Local SQL or pgTAP authorization tests, client integration for affected entry points | [Supabase and PostgreSQL](security/supabase.md). Use Security Advisor findings from an approved environment as leads. |
| API or UI trust boundary | Contract tests and source review from request or data ingress to enforcement | Use configured Semgrep or Opengrep for matching source checks. [API](security/api-security.md), [TypeScript and React](security/typescript-react.md) |
| Secrets | Approved secret scan such as Gitleaks | Keep output redacted. [Supply chain and CI](security/supply-chain.md) |
| Dependencies | Project's advisory scanner or OSV-Scanner | Confirm package and resolved version from the lockfile. [Supply chain and CI](security/supply-chain.md) |
| CI and deployment | Workflow analysis such as zizmor, plus repository permission checks | [Supply chain and CI](security/supply-chain.md) |
| Complex source change or uncertain application policy | Primary review and existing checks | Choose one approved independent reviewer. Use Deepsec selectively where its source coverage fills an identified gap. [Reviewer adapters](independent-review.md) |

## Project profile

The project owns its policy. Keep a versioned review policy, authorization matrix, and threat model alongside source where appropriate. Pass the JSON policy explicitly with `--profile`. The host should obtain it from a trusted revision or workspace. [Example profile](examples/review-policy.json)

- `required_checks` lists stable policy check IDs that always apply.
- `surfaces` extends recognized surface path patterns. `high_risk_paths` raises risk for matching paths regardless of surface. Both accept `/` separators and Python shell patterns. `*` can span directory separators. Leading `**/` matches the repository root as well as nested paths.
- `surface_checks` adds required check IDs for matching or explicitly named surfaces. IDs name evidence the host already knows how to collect. The verifier executes no profile commands.
- `require_registry` makes a trusted finding registry mandatory for verification.

The sample is for a multi-tenant application. A project should map its own actors, tenant membership, grants, sensitive stores, privileged service calls, asynchronous delivery, and deployment ownership to existing checks. Keep actual project policies and findings in the project.
