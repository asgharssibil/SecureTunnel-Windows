# Global kill switch — why it is not enabled, and what qualifying it requires

The shipping build reports `Protection: Scoped`. The WFP policy it installs
covers the service process only. A system-wide kill switch is **not** enabled
and is **not** claimed anywhere in the UI, the README or the release notes.

This document records exactly what is missing, what a review found wrong in
the existing candidate, and the procedure that has to pass before it can ship.

## What exists

`native/wfp/policy.cpp` contains `ApplyGlobalLayeredCandidate`, a candidate
that installs, in one WFP transaction:

* ALE `AUTH_CONNECT` V4/V6: block everything, permit the server endpoint
  (remote address, port, protocol, physical interface LUID) and the tunnel
  interface.
* Transport layer V4/V6, outbound **and** inbound: block everything, permit the
  endpoint and the tunnel interface, so already-established flows are covered.

`native/wfp/recovery-lab.cpp` builds with `ST_ISOLATED_LAYERED_LAB` into a
harness with `--prepare`, `--isolated-vm-layered <journal> <normal|crash|hang>`
and `--recover <journal>`. It creates a separate V3 journal, refuses to run
when any policy is already installed, supervises the worker in a kill-on-close
job object, requires exact readback of the installed rules, and always removes
the exact journaled keys.

The candidate is deliberately not exported by the shipping bridge and not
wired into the service.

## Defects found by review — these block qualification

1. **ICMP is blocked everywhere, including through the tunnel.**
   The transport-layer block rules (`policy.cpp:349-351`) have no conditions,
   and the only transport permits are TCP and UDP (`policy.cpp:355-370`).
   Nothing permits protocol 1 or 58. Consequences: path-MTU discovery
   ("fragmentation needed") is dropped, so TCP connections inside the tunnel
   stall on large packets; `ping`/`tracert` stop working; ICMPv6 error
   reporting is lost.
   Fix: permit ICMPv4/ICMPv6 on the tunnel interface. This needs two more
   filter keys per transport row, which changes `GlobalLayeredKeys` and the
   V3 journal layout — so it must be done together with the qualification run,
   not blind.

2. **Loopback traffic is blocked.** The transport block rules have no
   conditions, so 127.0.0.1 and ::1 traffic is dropped too. Any local service
   (databases, dev servers, other applications' IPC over TCP) stops working
   the moment the kill switch engages.
   Fix: permit `FWPM_CONDITION_FLAGS` with `FWP_CONDITION_FLAG_IS_LOOPBACK`.
   Whether that condition is accepted at the four transport layers must be
   verified on a real machine — if it is not, the whole transaction fails and
   the policy is not installed (fails closed, but silently), which is exactly
   what the VM run has to catch.

3. **Inbound is blocked wholesale except the tunnel and the endpoint.**
   DHCP replies (UDP 68 inbound), link-local discovery and other host traffic
   are dropped. On a laptop that changes networks this can leave the adapter
   without an address after a reconnect.
   Fix: decide the product policy — either permit DHCP explicitly, or accept
   the breakage and document it. It must be a decision, not an accident.

4. **Boot-time coverage is not established.** Filters are installed with
   `FWPM_FILTER_FLAG_PERSISTENT`, so they survive a reboot, but nothing
   guarantees they are present and correct *during* boot before the service
   starts, and nothing guarantees they are removed if the service never starts
   again. A persistent "block everything" filter without a boot-time owner is
   a machine that cannot reach the network.

## Why it has not been run

Qualification requires a disposable Windows VM with:

* an independent hypervisor console (so the guest can be fixed without
  network access),
* a verified snapshot taken before the first apply,
* a copy of the journal outside the guest.

This workstation has no hypervisor that can create a Windows guest — Hyper-V
is not installed as a role, there is no VirtualBox, VMware or QEMU, and
creating a VM needs an elevated session that this agent does not have. Applying
the candidate on the host instead would be exactly the mistake the project
documents warn about: a persistent global block on a real machine, with no
independent console to recover it.

## Qualification procedure

1. Take a snapshot of the VM. Copy `WfpRecoveryLab.exe` (built with
   `ST_ISOLATED_LAYERED_LAB`) into the guest.
2. Run `scripts/qualify-global-guard.ps1 -ConfirmIsolatedVm` from an elevated
   prompt inside the guest. It prepares the journal, runs the three
   supervisor modes, recovers, and verifies absence.
3. While the policy is applied (the `hang` case holds it installed for 15 s),
   check from a second window and from outside the guest:
   * IPv4 and IPv6 TCP/UDP to a permitted destination works;
   * the same to a non-permitted destination fails;
   * ICMP echo to the tunnel gateway works (defect 1);
   * a loopback TCP listener still accepts (defect 2);
   * DNS resolves through the tunnel and does not resolve outside it;
   * the adapter keeps or regains a DHCP address (defect 3).
4. Reboot the guest with the policy installed and confirm the journal-based
   recovery restores connectivity, then remove the policy and confirm absence
   with `--recover`.
5. Only a run where every line above passes, recorded with the exact binary
   hashes, is a qualified kill switch. Until then the build must keep saying
   `Protection: Scoped`.
