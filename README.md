# SecureTunnel for Windows

Independent Windows VPN development repository. Version 0.1.0-dev is a core-only milestone, not an installable VPN. No network protection is implemented yet.

The lifecycle package serializes transitions and filters retired-generation callbacks. The profile package preserves original WireGuard/AmneziaWG text and rejects unknown fields and script directives. Native validation and actual protocol integration are pending.

Reference Android release: https://github.com/asgharssibil/SecureTunnel/releases/tag/v0.12.10 (read-only reference).

Run go test -race ./... and go vet ./... in CI. Do not interpret these tests as network verification. See KNOWN_ISSUES.md and TEST_REPORT.md.
