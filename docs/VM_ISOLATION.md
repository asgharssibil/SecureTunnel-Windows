# Managed Windows 11 guest in RC5

This is an unsigned test build. Use a recoverable lab and an independent local console. See [the RC5 test report](SecureTunnel-0.4.0-RC5-Report-FA.md) for what the published bytes have passed. Do not rely on the candidate for sensitive workloads.

## Choose a role and installation method

* **Agent** creates a Generation 2 VM with secure boot, a virtual TPM and a single network adapter on AgentLAN. Use one managed guest per switch. A management administrator and the day-to-day Workspace user are created during unattended setup.
* **Lab** starts disconnected. It is intended for disposable tests. It has no managed workspace or authenticated VPN path.
* Automatic Windows setup is selected by default. Choose a trusted local ISO, or use the pinned Microsoft evaluation download. The helper also checks the Microsoft signature of Windows setup. Check the hash and provenance of local media. Windows activation and personal software are left to the operator.
* With automatic setup cleared, creation attaches the selected ISO and starts the VM. Install Windows at the Hyper-V console. Manual setup does not provision the managed account, PowerShell Direct credentials or the guest VPN for you. Keep the network isolated. Use the automatic Agent flow for an integrated workspace.

## Traffic boundary

The Agent network is internal, with no NAT, bridge, forwarding or shared Internet connection. The guest starts without a default gateway. Connect can add an active-store route via 10.77.0.1 while setting up the guest TUN. Cleanup attempts to remove that route. Isolation has to hold even if a route remains. The host checks a single adapter, four extended port ACLs, router guard, DHCP guard and MAC spoofing settings. The permitted transport is TCP from 10.77.0.2 to 10.77.0.1 on port 7890. Keep the host firewall and these Hyper-V policies enabled.

The guest TUN carries applications without requiring them to understand proxies. It sends traffic over the authenticated relay. The helper validates the port policy and the dedicated relay executable. The relay has its own outbound restrictions. The additional guest DNS blocks are defense in depth. Neither a regular guest account nor a guest administrator is trusted to maintain this boundary. Host administrators and the hypervisor remain trusted. Do not enable redirection, host shares, enhanced session resources or a second network adapter for this guest.

The optional Windows Kill Switch is off initially. It applies to the host independently of the VM adapter ACLs. When the lock is on in VM-only mode, the relay needs a limited exception for its upstream. The rest of the host stays offline. A change to the lock in the active app ends a running VM session. Reconnect and verify the exit. Disconnect a whole-Windows tunnel before changing the lock. A removed application cannot maintain the Windows lock. Removing the application leaves the guest and switch in place.

## Interrupted setup and recovery

For unattended setup a temporary answer ISO contains a random setup password. Do not share that ISO, setup directory, checkpoints, VM exports or VM credentials. The account that started provisioning must retain access to its DPAPI data. On completion the helper removes the media, takes a clean checkpoint and verifies isolation before starting the guest. Keep the Workspace password shown at the console.

After enabling Hyper-V, the next logon can reopen the VM tab. Windows can still require administrator consent and selection of media. If managed setup is pending, the desktop can reopen the same workspace after logon. If that did not occur, use Resume with the original name and host account. Resume checks the managed VM, disk, temporary media and port policy. If the guest has already been modified or the media is missing, keep the VM isolated until the failure is understood. Do not reconnect it to Default Switch.

For existing RC4 workspaces, leave the original adapter and ACLs intact. On the first connection RC5 can migrate the recognized firewall rule and remove the old DNS configuration. An unexpected policy is refused. Uninstalling and reinstalling a desktop app is distinct from deleting a VM. The Remove action is limited to tagged VMs. The DeleteDisk option permanently deletes the managed disk and setup media. Preserve any needed data before removal.
