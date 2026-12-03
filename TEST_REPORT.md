# Test report

Verified 7bf461463a5a5eded024f387642f77bf3f57904a: run 47182274037 passed 19 Windows and 16 Linux core tests, one optional upstream test skipped in each. Run 47182274177 passed WPF build (0 warnings/errors), service build, local ACL pipe tests and scoped WFP IPv4/IPv6 filter creation/query/cleanup. Run 47182274085 passed upstream builds and config check. New WireGuard adapter, route verification, VLESS compiler and encrypted loopback traffic tests require CI results for this commit. No real internet VPN, driver, DNS leakage or persistent kill switch has been verified.
