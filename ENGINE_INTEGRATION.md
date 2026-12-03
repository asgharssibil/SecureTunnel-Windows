# Native engine integration — development

AmneziaWG v3 x64 uses its actual two-string embedded service ABI. sing-box is built from pinned v1.14.7 source. Both previously built successfully; synthetic configuration check passed.

WireGuard uses official wireguard-windows SCM service name convention, /tunnelservice path, Nsi and TcpIp dependencies and unrestricted service SID. The adapter creates a demand-start owned service, refuses an existing name, verifies configuration before deletion, polls SCM, and requires an independent probe. It does not install official binaries or stage profiles. Never pass caller-supplied filesystem paths through privileged IPC.

Windows route checks use GetBestInterfaceEx; they must be supplemented by LUID/GUID identity, packet tests, handshake and WFP verification. VLESS compiler accepts a restricted TLS/Reality subset, requires an explicitly resolved endpoint, builds TUN configuration with DNS detoured through the proxy and no direct fallback. Unsupported options are rejected instead of silently discarded. Native validation and actual route execution remain mandatory.

The upstream workflow now exercises two real sing-box processes with a synthetic encrypted Shadowsocks loopback connection and a local HTTP target; loss of the server must invalidate the probe. This is not a system-wide VPN test. The service deliberately refuses connections until protection and provisioning are integrated.
