# Virtual machine isolation (design note and helper script)

Status: **design note plus unverified helper scripts, an installer task and a GUI tab. Nothing here has been run on Windows.**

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

**Installer.** On Windows Pro/Enterprise/Education where Hyper-V is not installed yet, the setup offers a ticked "Turn on Hyper-V" task. It runs `dism /online /enable-feature /featurename:Microsoft-Hyper-V-All /all /norestart` and asks Windows to restart afterwards. Silent installs (CI) skip it unless `/EnableHyperV=1` is passed. It is not offered on Home editions (no Hyper-V there). Uninstalling the app does not turn Hyper-V off again.

**Virtual machine tab.** It shows whether Hyper-V is ready (installed but not running means: restart once, then check that virtualization is enabled in the PC firmware). "Get Windows ISO" opens Microsoft's download page, "Browse..." picks the file (a single `Win10`/`Win11` ISO in your Downloads folder is picked automatically), and "Install Windows automatically" is ticked by default. "Create VM" shows Windows' administrator prompt (UAC) once and an elevated PowerShell window runs `tools/vm-isolation/New-AgentVM.ps1` with `-Force` (the app's own dialog is the confirmation, so you are not asked to type YES again); the app and the service stay unelevated and the service is not involved.

**What the script does with automatic install** (`-Unattended`): mounts the ISO read-only, picks "Windows 10/11 Pro" (else Enterprise or Enterprise Evaluation, else the only edition; `-ImageIndex` overrides), creates a Generation 2 VM (Secure Boot, virtual TPM, no checkpoints during install), attaches the ISO plus a small generated answer ISO, presses a key for "Press any key to boot from CD or DVD", and waits until the guest has started and then powered itself off after its first-logon script. The answer file only partitions the new empty virtual disk, creates the local administrator `agent` with a random 20-character password and logs it in automatically (automatic sign-in keeps the password in the VM's registry; the VM is meant to be disposable, so never reuse that password). A registry value that lets Windows 11 finish its first-run screens without a network is set during setup. For role *Agent* the first-logon script sets the static address, no gateway, no DNS, IPv6 off, and points WinHTTP, the user's Internet Settings and `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` at the host proxy address. When the install is done the script removes both DVDs and deletes the answer ISO (it contains the password), takes a checkpoint (`clean install ...`; `pre-test ...` for role *Lab*), starts the VM and prints the password once. It is not stored anywhere else.

**What it cannot do.**

- Windows itself cannot be part of this app (Microsoft's licence does not allow redistribution), so you provide the ISO once. No licence key is supplied and Windows stays unactivated. If a consumer ISO still asks for a product key, click "I don't have a product key" in the VM console; the rest of the answer file still applies.
- It does not start a host-side proxy and does not connect a VPN. Until something listens on `10.77.0.1:7890` the VM has no internet at all. The development build keeps Connect disabled, so this is the expected state today.
- Without "Install Windows automatically" it only creates the VM; you install Windows from the console and take the checkpoint yourself with `New-AgentVM.ps1 -Action Checkpoint -Name <name>` (required by `docs/WFP_RECOVERY_LAB.md`).

Nothing in this section has been run on Windows. CI parses the scripts and compiles the installer and the GUI; it does not execute them.

## Not verified / not covered

- The scripts have never been executed; CI only parses them. The Hyper-V extended-ACL cmdlets, weight ordering and `bind_interface` behaviour are assumptions.
- Also unverified: the answer file (edition pick, disk layout, no product key), the IMAPI2 answer-ISO builder, the keyboard device call that answers the boot prompt, the first-logon network and proxy settings, completion detection (heartbeat then power-off) and the DISM call in the installer, and the registry value that lets Windows 11 skip the network page (`BypassNRO`; Microsoft may ignore it in newer builds).
- Forwarding-layer (WFP IPFORWARD) filtering for VMs is not implemented in this tree. An implementation exists on the separate branch `claude/windows-first-milestone` (different architecture, never run on Windows).
- Forwarded-traffic rules would not protect the host from the VM; keep VM-facing interfaces on the Public profile with default inbound Block.
- Interface LUIDs change when a switch is recreated; any LUID-based rule must be re-applied.

## Manual checks (not yet run)

There is no recorded result for any item below. Record each one as pass, fail or not tried, with the Windows edition and ISO used.

**Installer**

- On a Windows Pro PC without Hyper-V: install with "Turn on Hyper-V" ticked. Setup must ask for a restart, and after it the Virtual machine tab must show "Hyper-V: ready".
- With Hyper-V already on, or on a Home edition, the option must not be shown. A silent install (`/VERYSILENT`) must not turn Hyper-V on; adding `/EnableHyperV=1` must.
- Uninstalling must leave Hyper-V and existing VMs alone.

**Automatic install (`-Unattended`)**

- Create the VM from a consumer Windows 11 ISO and from an Enterprise Evaluation ISO, and once from a Windows 10 ISO. Note every screen that still waits for input (product key, language, account, region, "connect to a network").
- Cancel the administrator prompt: the app must say so and nothing must be created. Close the PowerShell window in the middle of the install and note what is left (VM, disk, `<name>-answer.iso` with the password); `-Action Remove -DeleteDisk` must clean up.
- At the end: the VM shows the desktop as `agent`, the password was printed once, both DVD drives are gone, `<name>-answer.iso` is deleted and a `clean install` checkpoint exists. For role Lab the checkpoint is `pre-test` and the adapter is not connected.
- In the VM: `ipconfig` shows `10.77.0.2/24`, no default gateway, no DNS server, IPv6 off. `netsh winhttp show proxy` and Internet Options show `10.77.0.1:7890`. `C:\Windows\Temp\securetunnel-firstlogon.log` exists and shows no error.
- A VM that is switched off by hand during Setup must not be reported as finished (the script checks the disk size).

**Isolation**

- Run `Manage-AgentNetwork.ps1` with `-WhatIf`, then Setup, Verify (all PASS), Remove.
- Confirm the ACLs allow only the host address (the VM cannot reach another LAN host or the internet directly).
- With the proxy running and the VPN stopped, the VM has no connectivity (capture on the physical adapter).
- DNS from the VM during connect, steady state and VPN failure.
