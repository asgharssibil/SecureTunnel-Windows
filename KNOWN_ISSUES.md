# Known issues

## 0.2.0 — current state

* The service now has a production composition root and the desktop can
  connect and disconnect through it. This path has been compiled and its
  configuration parser is tested, but it has **not** been executed against a
  live SCM installation in this environment (no administrator session), so
  install, connect and uninstall still need one elevated end-to-end run.
* No system-wide kill switch. The WFP guard remains executable-scoped, so it
  covers the service process only. `Protection: Scoped` is reported and the
  desktop says "Kill switch: not enabled in this build".
* The global candidate has three known defects that must be fixed and then
  verified in an isolated VM before it can ship: ICMP is blocked everywhere
  including inside the tunnel (path-MTU discovery breaks), loopback traffic is
  blocked (local services stop), and inbound is blocked except the tunnel so
  DHCP replies are dropped. See `docs/KILL_SWITCH_QUALIFICATION.md` for the
  analysis and the exact procedure; `scripts/qualify-global-guard.ps1` runs it
  inside a disposable guest.
* AmneziaWG: the DLL is now bundled and the service supports it, but no live
  AWG peer has been connected from this build, so the AWG path is compiled and
  packaged rather than field-verified.
* The installer is unsigned; SmartScreen warns. There is no updater. It also
  cannot verify its own Authenticode signature, so the pinned payload hashes
  protect against corruption and a swapped archive, not against a rebuilt
  installer from another source.
* `internal/session` and `internal/staging` protected-root tests need an
  administrator prompt.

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
