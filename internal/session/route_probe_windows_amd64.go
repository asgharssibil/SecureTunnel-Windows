//go:build windows && amd64

package session
import("context";"errors";"net";"net/netip";"time";"securetunnel/windows/internal/engine";"securetunnel/windows/internal/network")

func reservedAdapter(p Plan)string{
 switch p.Target().Engine{case "AmneziaWG":return "SecureTunnelAWG";case "WireGuard":return "SecureTunnelWG";case "sing-box":return "SecureTunnelProxy"}
 return ""
}
// NewTunnelRouteProbe checks the actual intended adapter and configured
// source for each explicitly approved probe destination. It never dials.
// It also refuses overlap with the previous engine's live adapter.
func NewTunnelRouteProbe(targets []netip.Addr)(ProbeFor,error){
 bad:=errors.New("tunnel route verification unavailable")
 if len(targets)==0||len(targets)>8{return nil,bad}
 seen:=map[netip.Addr]bool{}
 for _,ip:=range targets{if !ip.IsValid()||ip.IsUnspecified()||ip.IsMulticast()||ip.IsLoopback()||ip.IsLinkLocalUnicast()||ip.Is4In6()||ip.Zone()!=""||seen[ip]{return nil,bad};seen[ip]=true}
 targets=append([]netip.Addr(nil),targets...)
 return func(p Plan)engine.Probe{
  name:=reservedAdapter(p)
  if name==""{return nil}
  sources:=make([]netip.Addr,len(targets))
  for i,t:=range targets{ip,e:=p.TunnelSource(t.Is4());if e!=nil||t==p.Endpoint().Addr()||t==ip{return nil};sources[i]=ip}
  return func(ctx context.Context,g uint64)error{
   if g==0{return bad}
   for{
    if ctx.Err()!=nil{return ctx.Err()}
    n,e:=net.InterfaceByName(name)
    ready:=e==nil&&n.Flags&net.FlagUp!=0
    if ready{
     for _,other:=range []string{"SecureTunnelAWG","SecureTunnelWG","SecureTunnelProxy"}{if other!=name{if v,e:=net.InterfaceByName(other);e==nil&&v.Flags&net.FlagUp!=0{ready=false;break}}}
    }
    if ready{
     for i,t:=range targets{
      binding,e:=network.NewInterfaceBinding(uint32(n.Index),sources[i])
      if e!=nil||binding.Verify(ctx,t)!=nil{ready=false;break}
     }
    }
    if ready{return nil}
    select{case <-ctx.Done():return ctx.Err();case <-time.After(150*time.Millisecond):}
   }
  }
 },nil
}
