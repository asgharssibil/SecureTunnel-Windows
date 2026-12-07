//go:build windows && amd64

package session
import("context";"errors";"net";"net/netip";"securetunnel/windows/internal/engine";"securetunnel/windows/internal/network")

// NewTunnelDataProbe supplies the second-phase authenticated probe to the
// session factory. Select the reserved adapter for the actual engine and
// require its configured source address to belong to that live interface.
// No public health endpoint is chosen automatically.
func NewTunnelDataProbe(template network.HTTPSProbe,source func(Plan)(netip.Addr,error))(ProbeFor,error){
 bad:=errors.New("tunnel data verifier unavailable")
 if source==nil||!template.Server.IsValid()||template.Server.Port()==0||template.ServerName==""||template.Source.IsValid()||template.VerifyRoute!=nil||template.SocketControl!=nil{return nil,bad}
 return func(p Plan)engine.Probe{
  return func(ctx context.Context,generation uint64)error{
   if generation==0{return bad}
   name:=""
   switch p.Target().Engine{case "AmneziaWG":name="SecureTunnelAWG";case "WireGuard":name="SecureTunnelWG";case "sing-box":name="SecureTunnelProxy";default:return bad}
   n,e:=net.InterfaceByName(name);if e!=nil||n.Flags&net.FlagUp==0{return bad}
   ip,e:=source(p);if e!=nil{return bad}
   binding,e:=network.NewInterfaceBinding(uint32(n.Index),ip);if e!=nil{return bad}
   probe:=template;probe.Source=ip;probe.VerifyRoute=binding.Verify;probe.SocketControl=binding.Control
   return probe.Verify(ctx)
  }
 },nil
}
