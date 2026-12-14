# Supabase and PostgreSQL security review

Generic checklist for reviews that touch Supabase or PostgreSQL. Project
rules belong in the project policy, not here. Use synthetic data only. Never
run these checks against production without explicit operator approval.

## Trace the boundary

For each changed table, view, function, storage bucket, or Edge Function,
record the entrypoint, the guard, and the protected operation. Confirm the
guard runs before the operation on every path, including bulk writes,
upserts, `security definer` helpers, and storage object paths.

## Row level security and grants

- Every exposed table in `public` (or an exposed schema) has RLS enabled, or
  an explicit documented reason it does not.
- Policies cover the actual operations used (`select`, `insert`, `update`,
  `delete`), not only reads.
- Policies constrain rows by owner, tenant, or role claims. A policy that
  only checks `auth.role() = 'authenticated'` does not isolate tenants.
- `update` policies pair a permissive `using` with a `with check` that
  prevents moving a row into another tenant or changing its owner.
- Grants are least privilege. `anon` and `authenticated` do not receive
  broad table grants by default. Service role keys never reach the browser.
- Views do not bypass RLS. Prefer `security_invoker` views or recheck the
  underlying policies explicitly.

## Privileged functions

- `security definer` functions pin `search_path`, validate callers, and do
  not accept a caller-supplied schema or table name without an allowlist.
- Functions exposed through PostgREST have intentional `execute` grants.
  Revoke from `public` when only specific roles may call them.
- Privileged helpers are not reachable from client RPC endpoints unless the
  authorization check inside the function is the security boundary.

## JWT and claims

- Authorization uses verified `auth.jwt()` claims (subject, role, tenant or
  workspace claims), never client-supplied headers alone.
- Claim changes (tenant switch, role grant) revalidate server side. Do not
  trust a tenant identifier from the request body when a token claim exists.
- Edge Functions verify the caller the same way before using a service-role
  client, then scope every query by the verified tenant or owner.

## Storage

- Bucket policies constrain object prefixes per owner or tenant for both
  read and write operations, including `insert` into a bucket path.
- Public buckets contain only intentionally public objects.

## Local verification

Run local checks only, against a local or development project:

```sh
supabase db lint --level warning --fail-on warning
supabase test db   # pgTAP authorization tests, requires `supabase start`
```

`supabase db advisors --type security` queries a linked project. Run it only
when the operator has explicitly configured remote advisors. Record which
checks ran locally and which results came from an approved advisor run.

Write pgTAP authorization tests that switch to the nonprivileged API role
and set synthetic JWT claims, then assert row visibility and denial. Use
UUID-shaped synthetic identities, grant the test role only the access a real
client has, and never run policy assertions as the table owner, because the
owner bypasses RLS and the test would pass vacuously:

```sql
BEGIN;
SELECT plan(2);
-- Fixture rows belong to tenant A (11111111-1111-4111-8111-111111111111).
SET LOCAL ROLE authenticated;
SELECT set_config('request.jwt.claims',
  '{"sub":"22222222-2222-4222-8222-222222222222","role":"authenticated","tenant_id":"11111111-1111-4111-8111-111111111111"}', true);
SELECT is((SELECT count(*) FROM notes), 1::bigint, 'user sees own tenant rows');
SELECT throws_ok($q$INSERT INTO notes(tenant_id, body) VALUES ('33333333-3333-4333-8333-333333333333', 'x')$q$,
                 '42501', NULL, 'cross-tenant insert denied');
RESET ROLE;
SELECT * FROM finish();
ROLLBACK;
```

Treat a missing RLS policy, an unrestrained privileged function, or a
cross-tenant test regression as blocking until disproven with evidence.

Database snapshot identity for evidence. The review CLI binds database
steps to the exact candidate schema by hashing the sorted
`supabase/migrations/` file names and contents, `supabase/config.toml`,
and the linked project reference into the step inputs. Editing any
migration after planning changes the binding and invalidates reuse of
earlier database evidence. Run authorization tests only against an
isolated local database built from that migration set. Never attribute
a lint, advisor, or pgTAP result to a candidate whose migration digest
differs from the planned snapshot.

In the V5 restricted lane, `database-policy-tests` runs against a fresh
disposable database instance inside the isolated worker job — never a linked
project and never a live connection string. The supervisor pins the worker
image, the ordered migration inventory, the expected schema hashes from the
trusted schema exporter (captured before and after migrations), and the
test/exporter tool digests. Authorization assertions execute as
non-privileged, non-owner roles under distinct principals from the schema
owner: same-tenant access must be allowed, cross-tenant and unauthenticated
access must be denied, and every assertion reports an explicit outcome.
The instance records its identity and is destroyed on every exit path. The
resulting database proof is finalized outside the worker as a protected
receipt artifact and anchored in the execution manifest; the attester
recomputes its digest and re-verifies it before signing. A missing or
inconsistent proof is INCOMPLETE, an observed unauthorized access is a
failure, and endpoint-only evidence cannot prove the absence of transient
schema drift. Operator configuration supplies the pinned inputs under the
`worker` section: `database_tools` (`test`/`exporter` digests),
`schema_before`, `schema_after`, `migrations`, `roles`, `harness`, and
`project_ref` (rejected in this lane).

## V5 isolation qualification

Before claiming isolation for a restricted deployment, run the opt-in
qualification command with an approved operator policy:

```
python evals/check_v5_isolation.py --policy PATH
```

It prints the qualification result as JSON and exits `0` only on a
complete proof, `1` on a failed assertion, and `2` when the policy is
unavailable. Qualification is never enabled automatically from fixture
tests. Operator configuration supplies the pinned inputs under the
`worker` section: `database_tools` (`test`/`exporter` digests),
`schema_before`, `schema_after`, `migrations`, `roles`, `harness`, and
`project_ref` (rejected in this lane).
