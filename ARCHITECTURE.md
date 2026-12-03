# Architecture and release gates

The reference Android repository is read-only. Independent Windows implementation targets supported Windows 11 installations first; Windows 10 support requires a supported OS edition and runtime qualification.

The current Go lifecycle manager is platform-neutral. Its Guard and Engine contracts are not security implementations. The Windows service must own the complete data path and enforce policy; a WPF .NET 10 LTS GUI must use a restricted named pipe, never direct privileged execution. Design candidates: official embedded AmneziaWG tunnel DLL, official WireGuard tunnel service, pinned sing-box TUN process, WFP owned persistent policy, DPAPI, and WebView2.

Release gate: compile and test on Windows; exercise controlled actual native and sing-box endpoints, IPv4/IPv6 packet capture and DNS, bidirectional switching, process/service failures, sleep and adapter changes, routing policy, signed driver provenance, installer upgrade/uninstall, signed updates. No stable release on unit tests alone.

Subscription candidates are not validated engine profiles. Conversion and engine-level validation are still required. Fetch is unprivileged and explicit only; do not call it from LocalSystem. Failed refresh must preserve the previous accepted profile list. Signed update verification is a primitive only; the updater must pin an independently provisioned trust key, check Authenticode when applicable, and use secure installer staging.
