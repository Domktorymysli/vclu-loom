# Security

vclu-loom parses data from the network and holds the keys of Matter fabrics, so security reports get priority.

Report a vulnerability privately through GitHub: Security → Report a vulnerability. Do not open a public issue.

What CI checks on every change: `gosec` through golangci-lint, `govulncheck` for known vulnerabilities in reachable code, the race detector, and fuzzing of every parser of network input (longer runs nightly).

CI itself: pull requests from forks run only on GitHub-hosted runners with read-only permissions; workflows never use `pull_request_target`, and third-party actions are pinned by commit SHA (updated by Dependabot).

Test keys in the repository (`internal/devcreds`, `third_party/connectedhomeip/credentials*`, `mcrypto` test vectors) are the public connectedhomeip development and test credentials. They are not secrets and must never be used in a product.
