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
