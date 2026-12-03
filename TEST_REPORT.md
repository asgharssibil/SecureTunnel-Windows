# Test report

Verified 8eaa4e7c6d5cb71b7e4f4750ffd82089a2c06a25:
- Core and Windows platform CI passed.
- sing-box VLESS, encrypted local traffic and config checks passed on the latest run; previous timeout root cause is not proven.
- Pinned upstream AWG TestAWGDevicePing failed: both directions logged handshake initiation/response but ICMP payload transfer timed out. This is an unresolved upstream data-path failure, not a success. The test remains mandatory in a separate job so it no longer suppresses independent native SCM tests.
- Native AWG service startup/route/stop passed on 258ca79.

New test switches actual native AWG and sing-box TUN adapters four times through the lifecycle manager, checks scoped OS routes, checks stale generation rejection and cleans up. It uses a test-only ordering guard, benchmark-range routes, no default-route/DNS changes, and no remote server. New AWG UAPI statistics adapter reads an owned service pipe after checking its PID, returning only redacted counters and handshake time. New CI results pending.
