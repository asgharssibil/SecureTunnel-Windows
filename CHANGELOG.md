# Changelog

## 0.2.0 — production service path and installer
- New `internal/service` composition root: protected plan registry, endpoint
  bootstrap, native engine factory, WFP guard, lifecycle manager, dispatcher
  and authenticated command host, assembled from an installer-written
  configuration file.
- `SecureTunnel.Service.exe --serve <config>` runs that composition root under
  the SCM. Engine paths and SHA-256 digests are installer-provisioned and
  re-validated on every start; nothing is accepted from IPC or argv.
- Route probe: the service confirms the tunnel adapter exists and that the
  default route uses it before reporting `Connected`.
- `control.ServeProvisionWithStatus` reports the live service state in the
  provisioning acknowledgement instead of a fixed development placeholder.
- `control.Qualifier` lets a composed backend declare Connect availability;
  a backend that omits it stays unqualified.
- Desktop: Connect and Disconnect are enabled for a qualified service, the
  protection chip states what the build actually enforces, and the window was
  restyled with explicit dark-theme control templates.
- `installer/setup`: single-file `SecureTunnelSetup.exe` that installs the
  service, engines, protected directories, Start menu shortcut and uninstall
  path. Bundles sing-box 1.14.8 and the signed WireGuard for Windows 1.1.1
  client, verified with WinVerifyTrust before the service is pointed at it.
- AmneziaWG: embedded `tunnel.dll` built from pinned upstream
  `e90531d15802cb976773f3b63443bc281f738ca3` with the reproducible S4 padding
  correction, plus signed Wintun 0.14.1 and the dedicated worker. The setup
  program verifies the Wintun signature before installing.
- `SecureTunnelSetup.exe --silent [--log <path>]` for unattended deployment.
- A contract test parses the exact JSON document the setup program writes, so
  a field-name drift between C# and Go fails in CI instead of at install time.
- Installer hardening after an independent review: the payload is pinned by
  SHA-256 per entry (`scripts/make-payload.py` writes `PayloadHashes.g.cs`) and
  setup refuses any entry that is not pinned or does not match; the program
  directory gets an explicit owner and DACL with read/execute but no write for
  users; setup refuses to touch an existing installation; it waits for the
  service to reach Running; `--silent` writes its log atomically (a planted
  link is replaced, never written through), reports failure through the exit
  code and deletes a stale result first; `--silent --uninstall` requires
  `--confirm`; `--user <SID>` binds the service to the intended account;
  uninstall only stops processes running from the install directory.
- `BUILD.md` documents the exact local build.

## Unreleased
- Windows x64 AmneziaWG embedded service ABI loader.
- sing-box stdin configuration validation and supervised subprocess adapter.
- User-scope Windows DPAPI primitive.
- Pinned upstream engine build workflow and synthetic integration checks.
- Bounded subscription import and signed update verification.

## 0.1.0-dev
- Platform-neutral lifecycle and preliminary native profile validation.
