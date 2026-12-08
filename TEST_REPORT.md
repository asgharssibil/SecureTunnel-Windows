# Test report

## 2026-12-08 — installer hardening (49deb1d)

An independent four-questions review of `3c78883` found real defects in the
unattended install path. Fixed and verified in this session:

| Defect | Fix | How it was checked |
| --- | --- | --- |
| `--log` could be written through a planted symlink by the elevated setup | atomic write to a new file + move over the target; stale result deleted first | code review; not executed (needs elevation) |
| log-write failure swallowed, always exit 0 | non-zero exit code on failure | code review |
| payload not pinned; setup hashed the bytes it installed | `scripts/make-payload.py` writes `PayloadHashes.g.cs`; setup refuses unpinned or mismatched entries | independent Python cross-check of all 13 entries: `problems=0` |
| program directory had no owner/DACL though SYSTEM loads DLLs from it | explicit protected DACL, read+execute for users, no write | code review |
| second `--silent` run broke an existing install | setup refuses before touching anything when the service is registered | code review |
| signer matched a substring of the certificate subject | requires the certificate's own CN | `WinTrust` harness: signed accepted, wrong publisher rejected, unsigned rejected |
| silent uninstall was destructive without confirmation | `--confirm` required; interactive path asks; only processes under the install directory are stopped | code review |
| unattended install bound the service to the elevating account | `--user <SID>`, validated | code review |
| `cmd/stawg` compared directories case-sensitively | case-insensitive cleaned comparison | build + smoke: exit 2 with no args and with a bad path |
| Linux CI lost the JSON contract tests | decoder split from Windows validation; OS-independent tests restored | `go test ./internal/service` on Windows and `GOOS=linux go build/vet` |
| contract test could not detect a rename | `TestInstallerConfigFieldParity` parses `Installer.cs` | renamed `amneziaDll` → test failed; reverted → passed |
| `BUILD.md` produced an uninstallable payload | worker built to `payload\engines\`; packaging step documented | read back the file |

Not executed, and still open: every step that needs an elevated session —
install, service start, connect, uninstall, and `--verify-payload` (the
manifest forces elevation, so even the read-only check cannot run unelevated).

CI on `49deb1d`: Core tests (both legs), Windows platform integration and
Upstream engine integration all PASS.

## 2026-12-08 — claude/production-service-and-installer

Local, Windows 11 x64, this workstation (not CI):

| Check | Result |
| --- | --- |
| `go vet ./...` (GOOS=windows and GOOS=linux) | PASS |
| `go test ./...` | PASS for control, engine, guard, lifecycle, network, profile, service, storage, subscription, update, vault. `internal/session` and `internal/staging`: 5 protected-root tests FAIL with `Access is denied` — this shell is not elevated; the same 5 fail identically on unmodified `3b8a879`. |
| sing-box 1.14.8 `check` on compiled vless/vmess/trojan/ss/hysteria2/tuic | PASS, 6/6 |
| `go test ./internal/engine -run Upstream` against that binary | PASS, including `TestUpstreamEncryptedTraffic` |
| Native WFP library and `policy-test.cpp` compile (MSVC 14.51) | PASS |
| `WfpPolicyTest.exe` at runtime | FAIL, ERROR_ACCESS_DENIED — not elevated; not a code result |
| Desktop build, launch, UI tree, rendered screenshots | PASS (three tabs, dark theme, empty state) |
| Installer build, `testzip`, embedded manifest `requireAdministrator` | PASS |
| `WinVerifyTrust` publisher check | PASS: signed WireGuard engine accepted, wrong publisher rejected, unsigned file rejected |
| AmneziaWG DLL build from pinned `e90531d` with `patch-awg-core.py` | PASS; `WireGuardTunnelService` exported; upstream `device` tests PASS |
| Wintun 0.14.1 archive SHA-256 and Authenticode | PASS (pinned hash and valid WireGuard LLC signature) |
| Install, service start, connect, uninstall on a real machine | NOT RUN — no elevated session available to this agent |

CI for this branch (GitHub Actions, `asgharssibil/SecureTunnel-Windows`):

* `6fd94a3` — Core tests: PASS (both legs), Windows platform integration: PASS.
* `6fd94a3` — Upstream engine integration: FAIL in the `amnezia` job at
  "Build actual x64 embedded AmneziaWG DLL", with an identical AWG build
  recipe that had passed on `84fda89`. Re-running the same commit's workflow
  on `e9f6e70` (documentation only) passed, so the failure was transient and
  its exact cause was never captured — treat that one run as unexplained.
* `e9f6e70` — all three workflows PASS: Core tests (both legs), Windows
  platform integration, Upstream engine integration (sing-box, amnezia and
  awg-peer jobs).

Verified 401a6f26634112184556fa1937c819ea28179dfd: all three CI workflows passed. Run 47206812962: original patched AWG peer transfer test passed five times; sing-box encrypted transfer passed; actual AWG SCM startup/route/stop passed; named WireGuard DPAPI passed; native three-engine scoped route switching passed seven transitions in 26.94 seconds, using official signed WireGuard and actual native AWG/sing-box interfaces. These tests are separate from global network protection or remote VPN qualification.

New scoped native WFP DLL bridge and Go lifecycle guard implement block-before-start, readback, commit, stale generation rejection and rehold on failure. New test drives the actual WFP DLL with a synthetic engine on the Go test executable's loopback scope. This is a scoped network enforcement test, not yet integrated with the three real motors. CI pending.

Run 47210558540: native C++ interface policy tests passed; service and desktop passed; new Go scoped guard test failed at ENGINE_START_FAILED_CLEANUP_FAILED after a loopback connection succeeded during the hold. Root cause not confirmed. Core CI passed. Revised test uses stable CI executable, verifies actual payload rather than TCP connect alone, compares in-process and independent-process probes in IPv4/IPv6, logs exact phase, and keeps mandatory enforcement assertions. New journal records exact protected GUIDs before policy installation and recovery test checks persistence after process exit. New results pending.

Run 47211349640: native C++ policy tests passed and Go guard compiled. PowerShell split the unquoted dotted test flags, causing `flag provided but not defined: -test`; neither Go enforcement nor recovery test executed. Corrected invocation with explicit string argument array and bounded timeout; both original mandatory tests retained. Core and upstream engines passed. New CI pending.

Run 47218230296 failed before any jobs were created. Inspection of HEAD revealed a malformed YAML block: the previous replacement inserted an exit-code check inside the quoted test regex and left an unindented continuation. Reconstructed the entire final invocation literally, preserving both mandatory tests and the timeout. Core and upstream runs passed. Windows enforcement and recovery remain unverified.

Verified daf28769a87a971cab0d6f03b98d7925448b07c7: all three CI workflows passed. Run 47222041714 logs show actual IPv4/IPv6 payload blocked during hold/start/stop/failure and restored on release, in both the current test process and independent child processes. Persistent scoped WFP survived owner process exit; journal-based recovery and release passed. This is executable-scoped loopback protection, not global/boot/reboot qualification. New exact WFP readback compares all condition fields, values, action, weight, owner and flags in a read-only transaction. Mandatory negative tests reject incorrect port, protocol, IP and executable scope while preserving the previous policy. CI pending.

Run 47278664901: new exact native readback test failed positive hold/endpoint/tunnel phases; filter installation returned success and rehold/release traffic assertions passed. The previous test short-circuited connection probes after readback failure, so this alone does not identify a traffic leak. Negative checks cannot be credited until positive readback passes. Core and engine workflows passed at 88771fc. New candidate uses explicit 64-bit WFP weights, checks effective weight as well as requested weight, allows only the non-semantic INDEXED bit in addition to PERSISTENT, and logs readback and actual connection results independently. No conditions or negative tests removed. Microsoft API reference: https://learn.microsoft.com/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0. CI pending.

Verified 8511946a1c8946235a6acf3b817fae560919d002: all three workflows passed. Run 47281741367 exact readback positive hold, endpoint and tunnel passed; invalid port, protocol, IP, executable and stale identity rejected. Actual scoped hold/commit/switch/failure/release and journal recovery passed. New guard monitor retains the exact committed values, checks native readback before engine health, reholds without endpoint exceptions if rules disappear, retires engine even when rehold fails, and does not report Guarded if protection is unknown. New native regression removes policy and checks that manager detects loss and restores scoped block. CI pending.

Verified run 47307310559: actual scoped WFP policy-loss recovery blocked IPv4/IPv6 payloads in the test process and independent child processes; journal recovery passed. Run 47304064097 had a transient sing-box encrypted-traffic failure; HEAD df1e153 adds diagnostic output and repeat run was in progress at inspection. New bounded service-side command dispatcher accepts only opaque 128-bit profile identifiers, resolves them through a trusted registry, rejects concurrent transitions, retains protection on disconnect/shutdown and reports unverified protection. Tests use synthetic backend only; production SCM still status-only. CI pending.

Verified b9a136d: all three workflows passed (47307891623, 47307891549, 47307891546). The prior diagnostic sing-box run also passed. New ServeCommands routes bounded frames through actual named-pipe token SID authentication to a dispatcher. The main SCM host uses this authenticated transport with the status-only development dispatcher; actual connect/switch remains disabled. New pipe integration uses synthetic backend, tests positive command, busy rejection and wrong enrolled SID. CI pending.

Runs 47311796141 and 47311796061 failed TestAuthenticatedDispatcherPipe with ACCESS_DENIED; all engine tests passed. Pinned go-winio source (c4f33415bf55 pipe.go lines 253–283) confirms default DialPipeContext requests Anonymous SQOS. Updated test client requests Identification explicitly, matching the desktop NamedPipeClientStream. Added mandatory negative test for anonymous caller. Server authorization remains unchanged. CI pending.

Core and Windows platform passed at 705336d (47315194463, 47315194415), including authenticated pipe and SCM. Added strict URI compilers for Trojan, Shadowsocks, Hysteria2, TUIC, VMess alongside VLESS; native sing-box configuration check added for each supported subset. Single-peer AWG/WG endpoint binding preserves all fields except the explicitly resolved endpoint. No actual remote data-path validation for the five added protocols. New CI pending.

Added a parallel build packaging path to the native integration workflow after successful native switch test: self-contained WPF x64, service, profiles helper, native WFP, pinned native engines and signed driver/MSI, manifest with per-file hashes and CI ZIP. Package is explicitly non-installable development only; no release workflow or signature claim. Packaging CI pending.

Run 47316187146: all five new sing-box native configuration checks passed, native three-engine switching passed in 23.99s, and all five AWG peer traffic repetitions passed. Packaging alone failed at missing upstream-amnezia license. Verified the exact pinned upstream tree e90531d15802cb976773f3b63443bc281f738ca3 has no standalone license file; README.md contains a complete MIT license. New packaging explicitly checks the source revision, verifies the license text markers and copies the original README. Additional nested notices from the pinned sing-box tree are preserved. No license check bypassed. CI pending.

Verified cd70b83: all three workflows passed, development artifact 15839690787 was uploaded (111657815 bytes). HEAD 95174c6 added archive verification; core/platform passed, upstream still in progress at inspection. New session plan compiler binds the selected protocol to the exact compiled numeric endpoint and required TCP/UDP transports, rejects protocol mismatch and raw JSON, and preserves AWG fields. Windows factory snapshots plans and trusted binaries, delays staging and engine start until lifecycle Hold, and removes only its own staged files after confirmed stop. Tests added for plan mapping and no premature side effects; CI pending. No claim of production service integration or global protection.

Added mandatory native factory integration after actual engine builds: synthetic single-peer AWG/WG plans and a test-only scoped sing-box TUN plan, actual Windows service/route transitions and scoped WFP readback, followed by staging cleanup. No global firewall change or public VPN traffic. Fixed typed-nil adapter interface construction on errors before testing. CI pending.

Verified 490fbf4 all three CI workflows passed; native factory switched AWG/WG/sing-box/AWG with actual route and scoped WFP readback in 17.27s. Archive verified and artifact 15847505211 uploaded. New authenticated session host binds dispatcher and periodic lifecycle monitor to real named-pipe commands. The native test now commands all four engine transitions through the pipe and removes scoped WFP externally to exercise automatic monitor recovery; tests are scoped to CI, not system-wide. Added protected create-only machine registry and tamper regression. Failed start/route and failed old-engine stop now rehold without endpoint exceptions. CI pending. Production SCM and UI remain disabled until global protection and real data-path qualification.

Added explicit Off/Smart/Strict lifecycle policy candidates with startup arm, user disconnect and shutdown semantics, default existing manager remains Strict. Off retains temporary transition hold and releases only after confirmed start/retirement. New mode tests cover explicit disconnect, failure and stop failure. Dispatcher delegates user disconnect/shutdown to mode-aware manager. Desktop now has selected profile and command client with bounded IPC, automatic status refresh and controls gated by a qualified production service; this build explicitly rejects canConnect=true until system-wide qualification. No global firewall activation. CI pending.

Added a mandatory-data-verification constructor and optional native session factory data probe. Route readiness precedes WFP commit; authenticated payload verification follows before publishing Connected, and monitor revalidates it. Implemented explicit numeric-IP, source-bound, TLS-verified, nonce-echo HTTPS probe with route checks before/after; no DNS, proxy, redirects, default remote destination or insecure TLS. Local synthetic TLS tests and lifecycle rejection tests added. Actual remote health server and system-wide tunnel binding remain unprovisioned. CI pending.

Added scoped WFP V2 dual-transport atomic policy, distinct TCP and UDP permit keys, exact readback and explicit cleanup. V1 ABI and journal unchanged. Native test uses TCP and UDP loopback with same port, unrelated port denied, mode changes and readback mismatch. No global rules applied by this test. CI pending.

903b0b9: all three workflows passed. Actual scoped WFP test masks 0/1/3/2/0 passed, TCP/UDP permitted solely on the selected port; exact readback and restore passed. Added Go V2 adapter, separate machine-protected journal and recovery, native Go dual endpoint test and V2 session host integration. Subscription HTTPS display fragments are stripped before fetch, preserving path/query; regression added. CI pending; no global protection claimed.

Added opt-in sing-box process_path split-policy compiler (pinned upstream supports process_path and find_process). DNS hijack precedes explicit selected-app direct route, unknown processes default to proxy. Validates absolute Windows EXE paths, rejects wildcard/relative/duplicate/UNC paths, disallows implicit bypass. Actual native sing-box check added. No runtime process attribution, physical-interface permit, WG/AWG split or global guard qualification yet. Updated older URL test to reflect intentionally accepted stripped display fragments. CI pending.

780dfd7: all three workflows passed, including native sing-box split config check, V2 WFP integration and subscription fragment regression. Added bounded separate provisioning protocol, authenticated Windows pipe, anonymous rejection regression, single active write, selected user-vault candidate accessor and trusted bootstrap/compiler-to-store boundary. No production pipe registration or writable registry yet. No global firewall changes. CI pending.

Added separate global ALE candidate reusing atomic dual-transport policy, global IPv4/IPv6 default blocks, exact engine executable/endpoint/transport/interface permits, tunnel-interface permit and exact readback. Scoped entrypoints still reject null scope. Global candidate is not exported from DLL, not invoked by SCM, and not applied to hosted CI machines; CI only compiles and tests invalid-input rejection. Packet egress/inbound, boot/recovery and isolated Windows VM qualification are required before global enablement. CI pending.

a2a0f4e: all three CI workflows passed; global ALE candidate compile/invalid-input validation only. Added append-only durable machine-DPAPI plan store, compiler revalidation on storage and restart, immutable profile IDs, idempotent retry, bounded storage and dynamic factory lookup. Existing validated plans remain unchanged across transitions. Added regression for durable provisioning, duplicate changes and tamper rejection. Root directory must be protected by trusted provisioning, no production activation yet. CI pending.

Added create-only installer-owned protected root lease: exact protected SYSTEM/Administrators DACL, owner check, non-reparse ancestor handles without delete sharing, root held until close. Added protected plan store variant and post-close rejection. Native Windows regression checks directory lease, create-only behavior, ordinary directory rejection and encrypted file handling; platform workflow now explicitly exercises staging and session packages with race detector. No installer or global protection activation. CI pending.

9af5a65: upstream engines passed; core Windows and platform service failed TestProtectedRoot because metadata-only directory handle did not deny rename. Request FILE_LIST_DIRECTORY in addition to FILE_READ_ATTRIBUTES/READ_CONTROL to engage file share checks. Retain negative rename test and require successful rename after all handles close. This is a candidate fix pending real Windows CI; no protection qualification claimed.

Added a native Windows end-to-end provisioning regression: user DPAPI vault import/selection, identified named pipe, compiler, protected machine-DPAPI append-only store, dynamic factory lookup, duplicate retry and restart revalidation; anonymous client must not publish a profile. Synthetic fixture, no external VPN or global policy. Existing platform service/core tests include this package. CI pending.

Added unprivileged provisioning client with SCM PID verification before secret transmission, bounded response, timeout, rejection of unregistered pipe, helper provision operation and desktop connect prerequisite. Production GUI remains disabled and production SCM provision listener remains unwired. Fixed Off-mode release ordering so authenticated data-path proof precedes guard release; regression for success and failure. CI pending.

b375436: all three workflows passed. Added offline endpoint extraction/validation for all eight supported native and proxy protocols, with trusted resolver injection, no implicit OS DNS, no SNI/Host-header DNS lookup, literal bypass, bounded answers, IPv4 preference with IPv6 fallback and original AWG preservation. Full compiler validation precedes lookup. Actual guarded resolver not yet installed; CI pending.

Added explicit numeric-endpoint DNS-over-TLS resolver with source binding, TLS identity validation, mandatory pre/post guard authorization, bounded A/AAAA response parsing, response ID/question checks, CNAME-chain validation, no OS resolver/UDP fallback. Local TLS fixture and malformed response/guard rejection tests added. This component is not provisioned with a public resolver or connected to global WFP yet. CI pending.

Run 47557523583 failed Linux and Windows vet due to unused net import in TLS resolver test; other two workflows passed. Removed unused import without removing tests and added unrelated DNS answer regression. CI pending.

e5de3f0: all three CI workflows passed. Added actual SCM provision-only development mode (explicit admin args and protected root initializer). LocalSystem opens only machine registry, not user vault. Default remains status-only; no DNS queries, WFP or tunnel activation. Added actual SCM + profile helper integration covering PID-verified IPC, durable encrypted record, idempotency, hostname fail-closed and restart. CI pending. Production connection and guarded resolver integration remain unqualified.

8e7521a: all three CI workflows passed. Added lab supervisor with create-only GUID journal, suspended child and kill-on-close Job Object, bounded wait/termination, exact owned policy removal and read-only absence verification. Hosted CI runs scoped normal/crash/hang/recovery only; global variant compile-only with explicit isolated VM instructions. Supervisor crash still needs independent console/snapshot recovery; global packet/boot/leak qualification not performed. CI pending.

61c37ac: all three CI workflows passed (47603477854, 47603477844, 47603477812). Hardened recovery supervisor to require exact persistent block-policy readback instead of mere sublayer presence, require expected termination code, and always attempt cleanup after confirmed termination even if exit-code query fails. Added create-only journal reuse rejection and repeated recovery regression. Global variant remains compile-only. CI pending.

c44f6f29: Core and upstream passed; Windows WFP job 145948594181 stopped immediately after dual-test compilation, before any dual phase output. Exact cause unconfirmed. Added bounded paired TCP/UDP fixture allocation retries (independent port namespaces), baseline and startup diagnostics, and explicit CI executable exit-code logging. All policy assertions retained; existing dual test exercises the revised fixture. CI pending.

5f604ef all three workflows passed. Added dedicated journaled executable-scoped WFP DNS exception with exact readback, route identity checks, TLS resolver, block-only restoration and an explicit provision-only SCM opt-in. Actual loopback TLS + native WFP integration test pending CI. No public resolver selected, no global protection, no production connection enabled. Existing immutable plan records do not yet support DNS refresh.

Added IncludeSelected and case-insensitive exact process path matching to sing-box split compiler; unidentified processes retain proxy route, DNS hijack stays first. Added trusted split plan construction limited to sing-box and explicit Kill Switch Off, with negative Smart/Strict tests and pinned upstream checks for both modes. Actual process attribution, persistent policy/GUI integration, native-engine per-app routing and global WFP direct exceptions remain unqualified. CI pending.

Run 47681859125 failed in TestNativeScopedDNSBootstrap: initial scoped hold failed, despite successful WFP readback. Do not claim guarded DNS runtime qualification. Align test executable path with native guard CI (explicit compiled EXE rather than transient go test binary), add diagnostics for prior and new destination; retain both negative assertions. This is a diagnostic retest, not proof of root cause. CI pending.

b38a1a9 all three workflows passed. Added protected create-only admin split policy, per-profile authenticated provisioning into version-2 durable DPAPI plan records (legacy v1 retained), restart roundtrip and tamper tests, actual SCM provision-only split fixture, and lifecycle restriction that rejects split plans under Smart/Strict before changing an active session. CI pending. No production connection, runtime process attribution or GUI configuration activated; protected mode bypass and native engine split remain unqualified.

6a35caf all three workflows passed. Added actual Windows IP_UNICAST_IF / IPV6_UNICAST_IF pre-connect socket binding and readback, LUID/GUID and source-address validation, guarded DNS integration, and reserved-adapter authenticated HTTPS probe provider for the session factory. IPv4/IPv6 loopback HTTPS and stale identity rejection tests added; native scoped DNS regression retained. CI pending. No public health service selected; no production SCM activation or global packet/boot qualification.

ecd44d5 diagnostics: Windows core run 47778669112 reports IPv4 SET accepted, GET equals host interface index rather than network-order SET value; IPv6 authenticated transfer passed. Platform 47778669084 failed scoped DNS transfer after successful hold. Corrected exact readback comparison to host index for both families, retaining IPv4 network-order SET per Microsoft IPPROTO_IP socket options documentation (https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options). Added explicit native host-order and zero-reset assertions. No weakening of interface identity, route checks or WFP authorization. Both failing workflows require retest; no production readiness claimed.

829136d all workflows passed. Added atomic V3 global candidate spanning ALE outbound and inbound/outbound IPv4/IPv6 transport with exact scoped endpoint and tunnel conditions, unique 25-key journal, exact readback/removal, invalid/aliased key regression, and separate pre-journaled isolated VM recovery lab. Hosted CI compiles only the valid global candidate; no global filter activation. Packet/boot/runtime qualification still requires isolated VM; service and final installer remain disabled. CI pending.
