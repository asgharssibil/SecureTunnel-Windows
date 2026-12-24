# SecureTunnel 0.3.0 RC1 for Windows x64

The optional **System-wide kill switch** task installs a Smart WFP policy for numeric sing-box profiles only. Use a disposable VM with a local console and snapshot. Filters can interrupt remote access, DHCP and LAN. This unsigned candidate is not qualified for sensitive traffic. The normal native task still uses a service-only guard. Status-only setup is unchanged.

Global mode starts disarmed. Connect installs persistent IPv4/IPv6 ALE and inbound/outbound transport blocks with exceptions for the pinned worker endpoint and selected tunnel. Unexpected loss retains blocks. After service restart, an existing policy is returned to block-only. Disconnect deliberately releases direct access. Offline recovery via Installed apps removes the owned filters and checks absence before deleting the journal. Keep the installation files for recovery. No boot-time guarantee, guest forwarding protection, public DNS or leak certification. VM isolation must be tested separately.

## Earlier 0.2.1 scope and instructions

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

## Checks

The Windows workflows exercise the installed status service, installer overwrite refusal, removal, the opt-in preview with synthetic single-address WireGuard and AmneziaWG routes, and process-scoped WFP behavior. VM tests distinguish actual creation from guest installation. Check the workflow results for skips and failures. The old progress logs describe earlier milestones.
