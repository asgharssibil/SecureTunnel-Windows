# Profile management

The desktop launches SecureTunnel.Profiles.exe as the logged-in user. Its stdin accepts bounded profile data or an HTTPS subscription URL; only operation names and random IDs are sent as arguments. It uses the existing Go subscription parser, and saves original candidate data in a DPAPI-encrypted file in LocalAppData/SecureTunnelWindows. File locking serializes concurrent operations and an atomic replacement protects the old vault from failed writes. A corrupt vault is not silently overwritten. Identical raw candidates are deduplicated. The desktop receives only protocol and random ID; no raw keys are displayed or logged.

Fetch is explicitly opt-in because VPN protection is not active. No redirects or periodic background fetch. The source URL is not stored. The vault does not implement cross-user provisioning, refresh groups, QR scanning or connection. Installer-owned executable location and stronger ACL/reparse-point verification remain prerequisites for production. Never elevate the profile helper or run it as LocalSystem.

The CI smoke test invokes the actual desktop helper using redirected stdin and an isolated per-user test vault, then checks import, deduplication, listing and deletion. No external fetch occurs in this test.
