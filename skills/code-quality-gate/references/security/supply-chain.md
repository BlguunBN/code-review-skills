# Review dependencies, secrets, and CI

- Review manifest and lockfile changes together. Confirm which dependency version, package source, install scripts, and build outputs actually change. Validate scanner alerts against the resolved dependency and runtime scope.
- Scan with approved tooling that redacts secret values. Restrict credential discussion to type, location, and remediation. Check browser bundles, logs, artifacts, and generated config for unexpected disclosure.
- Trace CI event, checkout provenance, job permissions, secrets, and artifact consumption. Minimize token permissions and segregate untrusted contributions from privileged jobs. Verify third-party action and container provenance against project policy. [GitHub Actions security](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions)
