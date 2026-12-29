# Development EXE and update pipeline

## What the RC5 installer does

The x64 installer uses a pinned Inno Setup 7 compiler. The test build is unsigned. It installs verified bundle files and third-party notices under Program Files and registers the Windows service for the installing account. Elevating with a different administrator account can enroll that account. The interactive path includes the VPN service. A silent install without an explicit service task tests status-only mode. The full automated lab selects the native task. The optional WireGuard client installer checks its publisher. The optional Hyper-V feature can require a restart.

The Windows Kill Switch defaults to off. Changing the setting in the app uses the authenticated control pipe. The service persists the selected policy. An armed policy can interrupt LAN, address acquisition and remote administration. Use a disposable test host with local recovery access. See [VM isolation](VM_ISOLATION.md) for the separate guest policy.

The installer refuses an occupied target directory or reserved service. To migrate a preview, first disconnect the app, stop using the workspace and preserve your data and recovery media. Uninstall locally before installing the new version. Uninstalling removes the Windows protection. The protected guest port ACLs remain. The installer does not perform an atomic in-place upgrade or rollback.

## Update verification

The update package now downloads only a versioned signed manifest and exact named installer from the fixed GitHub repository. HTTPS only, bounded response, explicit CDN redirect allowlist, no default proxy, signature before installer fetch, version/architecture/digest checks, create-only staging and no execution. A trusted public key and protected staging root are required. No publisher key or production release is enrolled; no automatic installation or launch until signed publishing and upgrade/rollback are implemented and qualified. Tests use synthetic signatures and a local HTTPS fixture.

For the evidence and remaining release requirements, see [the RC5 report](SecureTunnel-0.4.0-RC5-Report-FA.md).
