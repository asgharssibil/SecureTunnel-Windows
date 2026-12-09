# Isolated Windows WFP recovery lab

Development-only, NOT a shipping kill switch or an installer. Hosted CI compiles both variants, but runs only the executable-scoped variant. It must never run the global variant.

The supervisor creates a new journal of nine GUIDs before launching the worker. The worker is assigned to a kill-on-close Job Object before execution. Normal exit, deliberate abnormal exit, and timeout all require removal of exactly the journaled policy and independent read-only absence verification. The worker deliberately leaves persistent rules behind for the supervisor. Recovery is idempotent and uses the same keys; no global firewall reset.

## Global experiment prerequisites

Use a disposable Windows VM with a hypervisor console independent of the guest's network and a verified pre-test snapshot. Do not use a production host, remote-only VM, or shared GitHub-hosted runner. An administrator must create an exclusively administrator/SYSTEM-controlled directory for the journal and executable. Copy the journal to an independent recovery location before any manual experiment; the current supervisor writes the journal immediately before launch, so for a global experiment the hypervisor snapshot is mandatory. A supervisor crash may leave persistent filters even though its Job Object kills the worker. Recover by using the independent console and exact journal, or revert the snapshot. There is no automatic out-of-guest watchdog in this implementation.

Build from an elevated VS developer command prompt with the Windows SDK:
```
cl /nologo /EHsc /std:c++17 /W4 /DST_ISOLATED_GLOBAL_LAB /Fe:WfpIsolatedGlobalLab.exe native\wfp\recovery-lab.cpp native\wfp\policy.cpp
```
Only in the isolated VM, with a new journal path, the explicit mode is `--isolated-vm-global <journal> normal`. Recovery is `--recover <journal>`. The global experiment is block-only ALE readback, not a packet capture or leak proof. A successful scoped test cannot qualify global filters, established sockets, boot, DNS, interface changes, or the user's VPN. Do not enable production Connect on this basis.

## Layered global transport candidate (V3)

The new candidate adds persistent IPv4/IPv6 inbound/outbound transport filters to the existing ALE outbound policy in a single transaction. It has 25 unique journaled GUIDs (one sublayer, 24 possible filters), with exact condition readback and exact-key removal/absence verification. Transport exceptions have a precise local interface, numeric remote IP/port, and TCP/UDP protocol; the tunnel exception is interface-specific. ALE remains separately app-specific for outbound endpoint authorization. Transport itself has no app identity. This does not yet qualify kernel transport, inbound app authorization, non-transport packets, forwarding, boot-time, DHCP/ND or established-flow behavior.

Compile-only on hosted CI: `WfpIsolatedLayeredLab.exe`. No valid global policy applied by hosted CI. On a disposable VM with independent hypervisor console and a verified snapshot, use the separate V3 journal:

1. `WfpIsolatedLayeredLab.exe --prepare <new-journal>` (administrator-protected directory). Copy the journal off-guest and confirm the snapshot before proceeding.
2. `WfpIsolatedLayeredLab.exe --isolated-vm-layered <journal> normal` (or crash/hang). This is a block-only readback/recovery experiment, not a traffic test. Do not run on a remotely managed machine or production host.
3. If interrupted, use the independent console and `WfpIsolatedLayeredLab.exe --recover <journal>` or revert the snapshot. Never use V1 journal or legacy binary for this variant.

The V3 binary requires an existing journal and absence of every owned rule before launch. The worker is job-contained and the supervisor removes only owned keys. A supervisor crash may still require external recovery. Actual packet capture, pre-existing TCP/UDP flows, IPv6 and physical link transitions must be measured independently before production use.

Reference: https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer

## Independent dual-stack synthetic payload qualification

The compile-only CI artifact includes the V3 executable and global-traffic-qualification.py. Only an administrator of a disposable Windows VM with a verified pre-test snapshot and independent hypervisor console may run its client mode. It refuses hosted CI. Prepare and independently back up the exact V3 journal first. Use a separate controlled dual-stack lab peer; do not use public hosts. Run the script's peer mode on that host with explicitly assigned IPv4/IPv6 addresses, an unused port, and a fresh log. Run client mode in the isolated VM with the same peer addresses/port, absolute original executable and journal paths, a fresh JSON report, and explicit --confirm-disposable-vm. See --help for exact options. It checks baseline echoes on pre-existing TCP/UDP sockets, fresh and established socket payloads during verified V3 block-only hang mode, and post-cleanup echoes. The supervisor removes exact journal keys and the client attempts exact recovery on failure. Preserve the journal and use snapshot/console if recovery is uncertain. Copy the report to the peer after cleanup and run verify with the independent peer log. An absent echo alone is insufficient: the peer must also confirm no blocked-phase payload arrived. CI tests only the evidence verifier and compiles the global lab; it does not activate the global policy. This limited experiment cannot establish absence of SYN-only traffic, packet-level leaks, DNS/ICMP/ND/DHCP, kernel WireGuard endpoint exceptions, sleep/boot/reboot or network-change safety. Capture packets independently and validate those cases before production qualification.
