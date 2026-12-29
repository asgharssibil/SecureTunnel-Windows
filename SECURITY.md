# Security

## Windows 11 x64 RC5

This unsigned development build still has [open release checks](docs/RC5-VALIDATION.md). Keep a recovery snapshot and an independent local console. Do not rely on it for sensitive traffic.

The Windows Kill Switch is optional and off by default. When armed, the service persists the host policy. The direct host connection can remain blocked after Disconnect, service failure and reboot. The policy can interrupt DHCP, LAN and remote access. The service and relay need restricted exceptions to contact the chosen VPN endpoint and to resolve its name over HTTPS. See [installation and recovery](docs/DEVELOPMENT_INSTALLER_UPDATE.md) before changing this setting.

The [managed VM](docs/VM_ISOLATION.md) uses a separate internal switch and Hyper-V port ACLs that remain in force when the host switch is turned off. Host administrators, host software and Hyper-V are trusted. A compromised guest may lie about the UI probe or change its own network state. The independent capture and switch checks are important. Their coverage is limited to the cases recorded in the [test report](docs/SecureTunnel-0.4.0-RC5-Report-FA.md).

Keep the profile vault, temporary setup media, diagnostic captures and VM checkpoints private. Never publish real subscription links, endpoint details, keys or tokens. Include the installer digest and the failing operation in a sanitized report.

## Early development notes

These notes describe the earlier executable-scoped test implementation. RC5 also has an optional system-wide policy.

Windows engine startup now gates sing-box configuration on assignment to a kill-on-close Job Object. The pinned process is not created suspended, so this is containment of a trusted engine, not an untrusted-code sandbox. Only internally compiled policy may be sent to the engine. Installer-owned directories, executable signature verification and robust route cleanup are still required.

Persistent WFP test is limited to its own executable AppId with random filter keys and local loopback traffic. No global filter or persistent user network policy is installed by the application. Use ephemeral Windows CI for this test. The WFP API supports persistent sublayers and filters; boot-time protection and multi-layer arbitration require a separate qualified production policy.

References: https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration ; https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer

Never commit production profiles, subscription URLs, signing keys or sensitive diagnostics.
