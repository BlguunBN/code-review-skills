# Review API security

For each changed operation, follow authentication and object, action, and field authorization to the response or state change. Check runtime validation, input limits, returned fields, method and content type, and any cookie or browser-origin requirements. Trace outbound requests and sensitive logging where relevant.

For callbacks and webhooks, verify provider authenticity, event identity, replay policy, and failure handling before side effects. Check existing negative and allowed tests for the normal application client. Use [OWASP API Security Top 10](https://owasp.org/API-Security/) for classification after confirming the finding.
