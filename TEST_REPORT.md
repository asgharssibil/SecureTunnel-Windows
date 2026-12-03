# Test report

Verified 0a50f7e2c0e25dadea52fb1e6f67acdaf42af1bd: core/platform CI passed. Run 47202839118: all three sing-box checks passed, actual AWG SCM startup/route/stop passed, and TestNativeEngineSwitch passed four scoped AWG/sing-box route transitions in 16.19 seconds. This used a test-only guard and no remote internet handshake. The separate pinned upstream AWG peer payload test failed in both directions and remains mandatory. Baseline peer comparison has been added to help isolate the failure.

New native WFP policy candidate adds adapter LUID/GUID validation, scoped physical endpoint exception and tunnel-interface permit with atomic transitions. The same function can express global outbound ALE rules, but CI invokes only executable-scoped loopback tests; production never calls it yet. CI verifies reject of mismatched GUID, hold, exact endpoint, tunnel interface and recovery. New results pending.

Run 47204225925 awg-peer: baseline TestTwoDevicePing passed (0.04s), native AWG TestAWGDevicePing failed both directions (12.04s). New source correction and five-repeat original test plus rebase regression pending. Other jobs were still running when this correction was prepared.
