# Test report

Verified commit 4e8a5d5c13335ecbb885eaed5e132c5c1b9ac82b: all seven jobs passed. Core run 47192280202: 24 Windows passes, 17 Linux passes, three optional upstream checks skipped in each. Run 47192280238: native builds and all three upstream sing-box tests passed. Run 47192280412: WPF and service compiled; persistent WFP readback, scoped IPv4/IPv6 blocking, narrow endpoint, atomic switch and release passed. Job Object termination test passed.

New user-scope DPAPI vault, CLI and WPF profile management require CI verification. No system-wide VPN or DNS leak test has passed. No production credentials used.
