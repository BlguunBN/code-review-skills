# V5.1 code graph qualification

OpenQodex 0.29.0 remains disabled (`oq_graph.CONTRACTS["0.29.0"]["enabled"] =
false`): captured responses had null `graph.generation`, and the Windows
synthetic run failed `fchmod` and fell back to an in-memory graph. No
production-grade or persistent graph claim may be made while this contract is
disabled.

Qualification runbook (operator-approved environment only):

1. Test a newer compatible OpenQodex version in a disposable environment;
   record `--version`, capabilities and exact commands.
2. Capture `graph build --full --json`, `graph status`, and query responses
   with explicit `--generation`; verify stable generation across process
   restarts.
3. Mutate reviewed source and verify the generation invalidates or changes;
   stale generations must be rejected and gathered edges discarded.
4. Verify the source inventory digest is unchanged after graph queries.
5. Run the TypeScript/TSX, SQL/RLS, Supabase Edge and Python dynamic ground
   truth fixtures and confirm callers/tests/impact edges match expected
   relationships while unknown relationships remain explicit omissions.
6. Add an enabled contract only with captured fixtures and protocol tests;
   otherwise keep the contract disabled or adapt an alternative backend
   behind the same contract.

The packet and strict evaluator always disclose `graph_coverage` (`status`,
`qualified`, `contract_version`, `languages`); partial/unavailable fallbacks
never satisfy `v5-graph` and are reported as omissions, not complete coverage.
The current repo has not run live OpenQodex qualification for a newer version.
