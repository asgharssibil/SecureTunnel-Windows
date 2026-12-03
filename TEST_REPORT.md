# Test report

Verified 8b100721bd1092429d3d9bf6ca00901de823d317: all three workflows passed. Run 47204759069: patched AWG original peer test passed five repetitions, buffer rebase regression passed five times, baseline WireGuard-mode peer test passed, actual AWG Wintun SCM route test passed, actual AWG/sing-box switching passed, and all sing-box tests passed. Run 47204757587: scoped interface WFP hold, endpoint, invalid GUID rejection, tunnel permit, rehold, release and actual main SCM start/stop passed. These results confirm the S4 correction for the specific tested regression.

New CI adds actual official WireGuard 1.1.1 signed MSI on disposable Windows runner, named machine DPAPI encrypted configuration with protected DACL, and expands the native scoped switching sequence to three engines, seven transitions. These new changes await CI. No remote internet or global kill switch qualification is claimed.
