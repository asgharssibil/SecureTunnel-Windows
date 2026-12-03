# Test report

Verified a7aabb14f03e0547996256e0c059736c4d94ed00: core, platform and upstream CI succeeded. Run 47185520481 explicitly passed TestUpstreamVLESSPolicy, TestUpstreamEncryptedTraffic and TestUpstreamSingBoxCheck on Windows. The encrypted test starts real sing-box client and server processes, transfers synthetic HTTP data over local Shadowsocks, and rejects the path when the peer is stopped. This is local proxy traffic, not an internet VPN or TUN leak test.

New Windows Job Object and persistent executable-scoped WFP traffic tests require verification of the new commit. No production user credentials are used.
