# Defensive security review

Start with the affected boundary. Name the actor, resource, action, and expected decision. Trace a real entry point through the authoritative check to the read, write, or side effect. Check which values come from the caller and which come from trusted identity or state. Follow alternate entry points that share the operation.

| Changed surface | Evidence to look for |
| --- | --- |
| Access controls or tenant-scoped data | Trace role, resource ownership, and tenant membership to server enforcement or the database policy. Verify both allowed and denied cases with repository tests. A UI gate or client-side filter is only supporting context. |
| External input or private data | Check validation where the data enters and handling where it is used or disclosed. Follow error responses, logs, background jobs, and provider calls when the change reaches them. |
| Credentials, dependencies, or CI | Select the configured secret scanner, advisory scanner, or workflow analyzer for the affected surface. Record the rule, coverage, and result. |
| Shared state, retries, or revocation | Trace the failure and retry path to the persisted state and side effect. Check atomicity, idempotency, and whether policy is rechecked where required. |

Check the nearest existing guard or control case that could refute each finding. Cite the relevant guard, affected operation, and impact. Label source reasoning and behavior verified by a test separately. Use authorized non-production tests and synthetic data for verification. Keep findings focused on impact and remediation.

Use the [routing table](tool-routing.md) to load the surface-specific guide and select configured checks. Use focused source review for application policy and business logic. An approved run of [Deepsec](deepsec.md) can supplement either approach. Report missing coverage under the [review protocol](review-protocol.md).

Classify confirmed findings by observable impact and required preconditions. Use critical for a broad severe compromise, high for material unauthorized access or a major integrity failure, medium for material impact with limiting conditions, low for narrow impact, and info for advisory hardening. Record confidence separately through the finding state. Add a CWE identifier when the root cause matches a specific weakness and use OWASP categories as cross-references. Neither taxonomy determines severity. [MITRE CWE](https://cwe.mitre.org/) · [OWASP Top 10](https://top10.owasp.org/2025/)
