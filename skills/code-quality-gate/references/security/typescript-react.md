# Review TypeScript and React boundaries

- Review runtime validation for HTTP bodies, messages, browser state, and provider responses. Trace assertions and non-null casts back to an actual validation point.
- Follow untrusted content to markup, URLs, and rendering adapters. Verify the real encoder or sanitizer and check the permitted data at the sink. Check `VITE_*` and other public build-time settings for server-only secrets.
- Trace identity changes, stale responses, route transitions, caches, and effects that carry private data. Confirm server enforcement behind UI visibility or feature flags. Verify cleanup and race behavior under the project's existing tests.
