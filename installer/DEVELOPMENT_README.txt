# SecureTunnel for Windows • x64 preview 0.2.1

This branch builds a Windows installer for testing. There is **no system-wide kill switch**. The Windows Filtering Platform guard covers the service executable only. Other applications and VM traffic can continue on a physical interface after a failure. The installer is unsigned.

## Install

1. Use the EXE from the matching Windows build and compare its SHA-256 with the build checksum. Remove a previous preview through Installed apps before installing. Use your own Windows administrator account for setup. The service is enrolled for that account.
2. Select **Native VPN preview** to install an automatic service with connection controls. Leave it unchecked for the original status-only preview. Enable Hyper-V only if you want to create VMs. It requires a compatible Windows edition and may require a restart.
3. In **Profiles**, import a supported single-server configuration with a numeric endpoint. Open **Connection**, select the profile, then confirm **Connect**. The app never connects on its own. Disconnect before uninstalling. Closing the window does not stop the tunnel.

The signed WireGuard 1.1.1 x64 client must be installed separately to use WireGuard. Its original MSI is included in the installation directory. The embedded AmneziaWG engine and sing-box run from the bundle. This preview accepts supported IP-based links only. Proxy profiles use 1.1.1.1 over the proxy for DNS. For native profiles, use one peer, at most eight route prefixes and one usable tunnel address per routed family. Preflight rejects unsupported inputs. Use only profiles and endpoints you trust.

**Tunnel route ready** reports local adapter and route checks. It does not confirm a handshake, internet access, DNS privacy or IP protection. Authentication of a remote challenge remains a separate laboratory feature. The optional service uses an executable-scoped guard and protected temporary worker files. After an engine failure choose Disconnect to release the service guard. If cleanup fails, keep the installation and journal for recovery.

## Virtual machines

The **Virtual machine** tab needs Hyper-V and your own Windows ISO. Lab boots with its adapter disconnected. Agent uses an internal switch and permits the configured host proxy port. A working proxy and end-to-end traffic isolation are separate from VM creation. See [the VM testing notes](docs/VM_ISOLATION.md). Automatic guest installation is experimental and disabled by default.


Pinned source:
SecureTunnel-Windows source commit: manifest.json
AmneziaWG Windows: e90531d15802cb976773f3b63443bc281f738ca3
AmneziaWG Go: v3.1.20260814, local S4 patch in ThirdParty/patch-awg-core.py
sing-box: 36c518d82febfc36a2ce65ab5557ab14948e9afa
Wintun: 0.14.1 (official signed binary)
WireGuard for Windows: 1.1.1 (official signed MSI)
See upstream repositories and accompanying licenses; corresponding source and redistribution obligations must be reviewed before distribution.
