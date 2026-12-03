# Test report

Verified 401a6f26634112184556fa1937c819ea28179dfd: all three CI workflows passed. Run 47206812962: original patched AWG peer transfer test passed five times; sing-box encrypted transfer passed; actual AWG SCM startup/route/stop passed; named WireGuard DPAPI passed; native three-engine scoped route switching passed seven transitions in 26.94 seconds, using official signed WireGuard and actual native AWG/sing-box interfaces. These tests are separate from global network protection or remote VPN qualification.

New scoped native WFP DLL bridge and Go lifecycle guard implement block-before-start, readback, commit, stale generation rejection and rehold on failure. New test drives the actual WFP DLL with a synthetic engine on the Go test executable's loopback scope. This is a scoped network enforcement test, not yet integrated with the three real motors. CI pending.
