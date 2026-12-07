# SecureTunnel for Windows

A Windows VPN client with a privileged service, a WPF desktop application and a
single-file installer. Version 0.2.0.

## What works

* Import a profile from the clipboard, a file, or an HTTPS subscription.
  Supported: WireGuard and AmneziaWG `.conf` files, and `vless://`, `vmess://`,
  `trojan://`, `ss://`, `hysteria2://`, `tuic://` links.
* Profiles are encrypted with DPAPI for the current Windows user and never
  leave the machine.
* Connect and disconnect through the Windows service. The desktop application
  never runs an engine and never holds a key.
* The service verifies the tunnel adapter exists and that the default route
  actually uses it before it reports `Connected`. A running process is not
  treated as a connected tunnel.
* Engine binaries are pinned by SHA-256 in an installer-written configuration
  file that the service re-validates on every start.
* `SecureTunnelSetup.exe` installs the service, the engines and the desktop
  application, and `SecureTunnelSetup.exe --uninstall` removes them.

## What this build does not do

* **No system-wide kill switch.** The WFP guard covers the service process
  only. If the tunnel drops, nothing blocks your traffic. The application says
  so in its window; do not treat this build as leak protection.
* No DNS leak test suite, no public IP or WebRTC diagnostics.
* No automatic updates and no code signature. Windows SmartScreen will warn.
* AmneziaWG is compiled and supported by the service, but no AmneziaWG DLL is
  bundled in this build, so AmneziaWG profiles are rejected at connect time.
  sing-box and WireGuard profiles work with the bundled engines.

## Build

See [BUILD.md](BUILD.md).

## Test

```cmd
go vet ./...
go test ./...
```

Tests that create SYSTEM-owned directories need an administrator prompt. See
[TEST_REPORT.md](TEST_REPORT.md) and [KNOWN_ISSUES.md](KNOWN_ISSUES.md) for the
current state, and [SECURITY.md](SECURITY.md) for the trust model.

The reference Android application is read-only and is not modified by this
repository.
