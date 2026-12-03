# Test report

Verified commit 376d2a19da39b5a3b882fa039f01de6192926c73:
- Run 47190984161: Windows platform build and persistent scoped WFP test passed: persistent readback, IPv4/IPv6 blocking, cleanup/restoration.
- Run 47190984084: real local Shadowsocks data transfer, VLESS policy and native sing-box check passed. Amnezia DLL build completed but its subsequent adapter test failed.
- Run 47190984246: Linux passed; Windows failed TestJobKillOnClose because it incorrectly required a nonzero exit code. The test now checks a live child before closing its job and bounded exit after close. New results are not yet verified.
- New native scoped endpoint-exception and atomic transition tests require CI verification.

No actual internet tunnel, system-wide persistent policy, boot-time protection or DNS leak test has passed. No production credentials used.
