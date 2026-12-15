# UniSys review usage notes

Use risk-adaptive review profiles rather than one expensive mode everywhere.
Database/RLS, Supabase Edge Functions, student records, report generation and
authentication changes require DEEP review and mandatory
`database-policy-tests` with a disposable PostgreSQL instance (pinned
migrations verified before and after tests, cross-tenant denied and
same-tenant allowed). A TypeScript build or lint pass never substitutes for
database authorization verification.

FAST is advisory for small UI/localization changes; STANDARD applies to normal
features with context and independent challenge; DEEP applies to
authorization, tenant, database and private-data surfaces. Use the
`v5-web` profile as a starting point and override only through an explicit,
pinned operator config outside the candidate repository.
