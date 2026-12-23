package session

import (
    "net/netip"
    "strings"
)

// PreviewRouteTargets samples the OS route table without sending packets.
// For native profiles sample an address inside every configured prefix.
// Reject excessive or ambiguous route sets before starting a worker.
func (p Plan) PreviewRouteTargets() []netip.Addr {
    if p.target.Engine=="sing-box" {
        return []netip.Addr{netip.MustParseAddr("198.18.11.7"),netip.MustParseAddr("2001:db8:7::1")}
    }
    if p.target.Engine!="WireGuard" && p.target.Engine!="AmneziaWG" { return nil }
    for _,line:=range strings.Split(p.config,"\n") {
        k,v,ok:=strings.Cut(line,"=")
        if !ok || !strings.EqualFold(strings.TrimSpace(k),"AllowedIPs") { continue }
        var result []netip.Addr
        for _,raw:=range strings.Split(v,",") {
            prefix,err:=netip.ParsePrefix(strings.TrimSpace(raw))
            if err!=nil || len(result)>=8 { return nil }
            local,err:=p.TunnelSource(prefix.Addr().Is4())
            if err!=nil { return nil }
            target:=prefix.Masked().Addr()
            if prefix.Bits()==0 {
                target=netip.MustParseAddr("198.18.11.7")
                if !local.Is4() { target=netip.MustParseAddr("2001:db8:7::1") }
            } else if prefix.Bits()<target.BitLen()-1 { target=target.Next() }
            if target==local || target==p.endpoint.Addr() { target=target.Next() }
            if !prefix.Contains(target) || !usableEndpointIP(target) { return nil }
            result=append(result,target)
        }
        return result
    }
    return nil
}
