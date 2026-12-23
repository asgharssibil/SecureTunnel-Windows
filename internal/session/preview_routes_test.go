package session

import (
    "net/netip"
    "testing"
    "securetunnel/windows/internal/lifecycle"
)
func TestPreviewRouteSamples(t *testing.T) {
    for _,tc:=range []struct{prefix string; count int}{
        {"0.0.0.0/0, ::/0",2},{"198.18.0.2/32",1},{"198.18.0.1/32",0},
        {"192.0.2.1/32",0},{"bad",0},{"127.0.0.1/32",0},
    } {
        p:=Plan{target:lifecycle.Profile{Engine:"WireGuard"},endpoint:netip.MustParseAddrPort("192.0.2.1:443"),
            config:"[Interface]\nAddress=198.18.0.1/32,fd00::1/128\n[Peer]\nAllowedIPs="+tc.prefix}
        if len(p.PreviewRouteTargets())!=tc.count { t.Fatal(tc.prefix) }
    }
}
