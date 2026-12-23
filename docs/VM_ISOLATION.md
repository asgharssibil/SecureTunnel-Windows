# Hyper-V virtual machines in the x64 preview

Setup offers Hyper-V as an optional Windows feature. The feature remains installed if the app is removed. Use a compatible Windows Pro, Education or Enterprise host with virtualization enabled. Supply your own x64 Windows ISO. Approve VM creation only after checking the name, role and selected image.

* **Lab** starts a Generation 2 VM with its network adapter disconnected. It is suitable for local tests. No Windows OS is bundled.
* **Agent** creates an internal virtual switch, defaults to host 10.77.0.1/24 and guest 10.77.0.2/24, and sets up TCP rules for the host proxy on port 7890. Keep forwarding, ICS, NAT and bridging off. Existing rules or subnet conflicts can prevent setup. Only use one Agent on that subnet. A host proxy bound exclusively to an approved tunnel is a separate requirement. The preview does not install one.
* The guard is scoped to the Windows service process. It cannot cover other applications, bridged traffic or forwarded guest packets. A running VM and four rules cannot prove isolation.

Manual setup is the default. Open the console in Hyper-V Manager and install your OS. For automatic installation, the helper selects an edition, generates a temporary answer ISO containing a random local administrator password, and uses PowerShell Direct to verify the guest completion marker. It then requests shutdown, removes the media, takes a checkpoint and restarts the guest. Save the displayed password before closing the administrator window. The answer ISO contains sensitive material if the process is interrupted. Keep the VM disposable. Automatic setup, OOBE variations, language, image licensing and guest network behavior still need real OS testing.

After a failed installation inspect the console and any attached answer media before retrying. The app does not automatically delete a partial VM. The Remove action is limited to tagged VMs. Adding -DeleteDisk removes the expected VM disk and answer ISO. This deletes data permanently. Shut down the guest and preserve any needed data first. Use Manage-AgentNetwork.ps1 with -Action Remove to retire an unused SecureTunnel switch. Uninstalling the app leaves VMs and virtual switches in place.

## Coverage

The build checks XML, generated guest scripts, subnet conflicts, restrictive port ACL fixtures, dynamic VHDX creation and the IMAPI2 UDF answer image. Where Hyper-V runs, the tests start a Lab VM and an Agent VM with nonbootable test media, inspect their host configuration and clean up the temporary resources. Check each workflow for actual pass, failure or skip. A successful host smoke test says nothing about a completed Windows guest installation or packet leakage.
