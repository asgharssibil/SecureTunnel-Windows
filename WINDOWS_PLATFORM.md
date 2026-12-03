# Windows platform

Service: SecureTunnelWindows (SCM); local named pipe uses a versioned, bounded JSON protocol with a deny-network-logon DACL, SYSTEM/administrator access and one installer-enrolled user SID. Only status is enabled while the engine/policy integration is incomplete. A Windows installer must independently resolve the intended user SID and harden the service image path and pipe ownership. The WPF development UI reads this status, never simulates a connection. It needs server identity verification and functional controls before activation.

Native WFP test: dynamic session, dedicated random sublayer and IPv4/IPv6 ALE connect block filters matching only the test executable. Transactional creation, filter lookup and session cleanup are exercised; no global block or persistent state is installed. This is deliberately separate from production kill-switch logic. Production protection requires owned persistent and boot-time policy, narrow exceptions, verified interface identities and recovery.

No installer or stable release is produced by the development workflow.

The desktop now verifies the local pipe server PID against the running SecureTunnelWindows SCM service before sending a status query. CI installs the actual service temporarily with the runner SID, queries it over IPC, stops it and removes it. This is a service-control test, not a VPN connection test. Installer ACLs and service binary signature remain prerequisites.
