# Virtual machine isolation (design note and helper script)

Status: **design note plus an unverified helper script. Nothing here has been run on Windows.**

This tree has no system-wide Kill Switch yet (see `KNOWN_ISSUES.md`): the guard is executable-scoped. A VM that reaches the internet *through* the host (Hyper-V Default Switch, an Internal switch with NAT/ICS, WSL2) is forwarded by the host, so even a future host-originated Kill Switch (WFP ALE connect layers) would not see its packets. Do not expect any host firewall rule in this repository to stop a VM today.

## Recommended topologies (strongest first)

1. **Internal switch with no NAT, plus a host-side proxy bound to the VPN adapter.** The VM has no route anywhere; the only reachable address is the proxy on the host-only address. If the VPN drops, the proxy has no path and the VM has no internet. Nothing is forwarded, so no forwarding rule is needed. The proxy is not part of this project.
2. **Gateway VM that holds the VPN.** The agent VM is attached only to a private switch shared with a gateway VM running its own VPN and kill switch.
3. **Hyper-V port ACLs** on the VM's adapter allowing only the host-side address, as an additional layer.

**Never use an External (bridged) switch** for a VM that must be confined: it sits on the physical network at layer 2 and bypasses both the VPN and any host IP-layer rule.

## Helper script

`tools/vm-isolation/Manage-AgentNetwork.ps1` (`-Action Setup | Verify | Remove`, supports `-WhatIf`): creates an Internal switch (default `AgentLAN`, host `10.77.0.1/24`) with no gateway, forwarding off, IPv6 and DNS cleared, refuses to run if a NetNat overlaps the subnet, adds one narrow inbound firewall allow rule (proxy port, from the VM address only, on that adapter only), and for `-VMName` attaches its single adapter, turns MAC spoofing off, DHCP/router guard on, and adds four Hyper-V extended port ACLs. Verify inspects configuration and exits non-zero on FAIL; it cannot prove isolation.

`tools/vm-isolation/sing-box-agent-proxy.example.json` is an unverified sketch of the host-side proxy (mixed inbound on the host-only address, direct outbound with `bind_interface` set to the tunnel adapter). Where the proxy resolves DNS is left for you to decide and test.

In the VM: static address, no gateway, no DNS server, applications pointed at the proxy. An application that ignores the proxy then has no connectivity, which is the intended failure mode.

## Creating the VM from the app

The desktop app has a **Virtual machine** tab: choose a name, a role and a Windows ISO **that you provide**, then "Create VM". Windows shows its administrator prompt (UAC) and an elevated PowerShell window runs `tools/vm-isolation/New-AgentVM.ps1`; the app itself and the service stay unelevated and the service is not involved. The script (Create / Checkpoint / Remove) makes a Generation 2 VM with Secure Boot and a virtual TPM, attaches your ISO, and for role *Agent* first runs `Manage-AgentNetwork.ps1` so the VM sits on the isolated switch; role *Lab* creates the VM with no network. It does not download or install Windows and supplies no licence key. After installing Windows, take the pre-test checkpoint with `New-AgentVM.ps1 -Action Checkpoint -Name <name>` (required by `docs/WFP_RECOVERY_LAB.md`). Requires Windows Pro/Enterprise/Education with Hyper-V enabled. Neither the script nor the GUI button has been run on Windows; CI only parses the script and compiles the GUI.

## Not verified / not covered

- The script has never been executed; CI only parses it. The Hyper-V extended-ACL cmdlets, weight ordering and `bind_interface` behaviour are assumptions.
- Forwarding-layer (WFP IPFORWARD) filtering for VMs is not implemented in this tree. An implementation exists on the separate branch `claude/windows-first-milestone` (different architecture, never run on Windows).
- Forwarded-traffic rules would not protect the host from the VM; keep VM-facing interfaces on the Public profile with default inbound Block.
- Interface LUIDs change when a switch is recreated; any LUID-based rule must be re-applied.

## Manual checks (not yet run)

- Run the script with `-WhatIf`, then Setup, Verify (all PASS), Remove.
- Confirm the ACLs allow only the host address (the VM cannot reach another LAN host or the internet directly).
- With the proxy running and the VPN stopped, the VM has no connectivity (capture on the physical adapter).
- DNS from the VM during connect, steady state and VPN failure.
