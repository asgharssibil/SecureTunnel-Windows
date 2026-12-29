# Known issues

## SecureTunnel 0.4.0 RC5 for Windows 11 x64

Read [the qualification record](docs/RC5-VALIDATION.md) for missing coverage and failed runs. Stable release remains blocked. Use a disposable machine with local recovery access. In this build Disconnect retains an armed Windows Kill Switch. Uninstall removes it. To switch it off, disconnect the Windows VPN and use the control in Connection. Changing the setting ends an active VM session in the app. The guest port ACLs remain in place. Use the same host account for elevation, installation and recovery.

The app runs one scope at a time. Selecting Entire Windows does not connect an offline managed guest. The standard Workspace user and the protected VM connection require automatic Agent provisioning. Manual ISO installation leaves Windows setup to the operator.

## Historical notes for SecureTunnel 0.3.0 RC1 for Windows x64

The optional **System-wide kill switch** task installs a Smart WFP policy for numeric sing-box profiles only. Use a disposable VM with a local console and snapshot. Filters can interrupt remote access, DHCP and LAN. This unsigned candidate is not qualified for sensitive traffic. The normal native task still uses a service-only guard. Status-only setup is unchanged.

Global mode starts disarmed. Connect installs persistent IPv4/IPv6 ALE and inbound/outbound transport blocks with exceptions for the pinned worker endpoint and selected tunnel. Unexpected loss retains blocks. After service restart, an existing policy is returned to block-only. Disconnect deliberately releases direct access. Offline recovery via Installed apps removes the owned filters and checks absence before deleting the journal. Keep the installation files for recovery. No boot-time guarantee, guest forwarding protection, public DNS or leak certification. VM isolation must be tested separately.

## Earlier 0.2.1 scope and instructions

# Preview 0.2.1

The optional native service enables experimental numeric-endpoint connections. Only service-process WFP rules are applied. Other applications and VMs have no system-wide kill switch. Adapter and routing checks do not prove internet connectivity. Full remote transfer, DNS and IPv6 leak testing, reboot recovery and automatic guest setup are unqualified. The separate status-only service still has no connection controls. No production signing or update channel.

## Historical development notes


Development only. AWG S4 regression, native three-engine scoped route switching, scoped WFP IPv4/IPv6 payload enforcement, exact WFP readback and process-exit recovery all passed (8511946). New live committed-policy verification and recovery from missing rules await CI. Scope remains limited to the test executable. No system-wide kill switch, boot-time or reboot qualification yet. Main service still refuses production VPN connections. Need protected installer-owned directories, global and packet-layer rules, actual end-to-end remote data-path validation, DNS leakage tests, split tunneling, GUI control, QR/browser, signed installer/update. No stable release authorized.

Scoped live policy loss and journal recovery now passed (47307310559). New asynchronous command dispatcher is not enabled in the production service. Requires trusted profile provisioning, global guard qualification and actual integration. Sing-box transient traffic failure still under diagnostic retest.

All three workflows passed at b9a136d. Added per-request named-pipe token verification and authenticated dispatcher transport, awaiting CI. SCM still exposes only development status; actual network backend not qualified. Generic named-pipe DACL writes and installed server binary trust require further review; no production connection controls or global kill switch claim.

Authenticated pipe positive test failed with default anonymous client. Corrected test client to Identification and retained anonymous/wrong SID denial tests. Await SCM test and token auth verification.

Authenticated pipe and service tests passed at 705336d. Added five strict proxy link compilers and single-peer numeric endpoint binding; native checks pending. Unsupported variants, raw JSON privileged execution, multi-peer endpoint policies and complete global guard/installer integration remain blocked.

Development bundle assembly added; not a final installer. Service remains production-disabled, global WFP and license/signing/release qualification outstanding. CI artifact must not be presented as a working VPN installer.

Run 47316187146 packaging failed because upstream AWG Windows uses README.md for MIT terms, not a LICENSE file. Corrected explicit pinned README copying and checks. New build pending; no installable release yet.

Packaging succeeded at cd70b83; development artifact 15839690787 is not an installer. New session compiler and factory are not yet enabled in main SCM. Trusted directory/registry provisioning, multi-transport endpoint WFP permits, system-wide enforcement, remote end-to-end testing and final installer remain incomplete.

490fbf4 native factory integration and package verified. New authenticated native command host, periodic monitoring, and protected registry await CI. Trusted bootstrap, directory ancestry, global/packet-layer WFP and split policies remain incomplete; no production service activation or final installer.

Mode semantics and desktop command transport candidates added. Global firewall enforcement, trusted provisioning, full data-path and DNS leakage qualification and actual enablement of Connect remain outstanding. This is not yet a functioning production VPN.

Global dual-transport ALE candidate is implemented but not exported or qualified. No global policy installed in CI. Actual per-packet egress, DNS/IPv6, boot/restart, established sockets, protected installer provisioning and safe recovery testing remain blockers. New provision pipe is not yet registered by SCM.

61c37ac: SCM provision-only integration and scoped WFP recovery lab passed all CI. Global ALE variant remains compile-only; no system-wide enforcement or production Connect. Hostname provisioning still requires guarded resolver integration. Final signed installer unavailable.
