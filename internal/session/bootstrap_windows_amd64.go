//go:build windows && amd64

package session
import("context";"errors";"net/netip";"securetunnel/windows/internal/guard";"securetunnel/windows/internal/network")

// NewScopedDNSBootstrap binds the approved DNS-over-TLS resolver to a
// journaled, dedicated service-executable WFP policy. All configuration
// comes from the admin/service, never from imported profiles or IPC.
// The interface identity is selected once per lookup and rechecked.
// No global firewall activation, implicit DNS, or direct fallback.
func NewScopedDNSBootstrap(dns netip.Addr,g *guard.DualScoped,resolver network.TLSResolver)(Bootstrap,error){
 bad:=errors.New("guarded DNS bootstrap unavailable")
 if g==nil||resolver.Authorize!=nil||resolver.SocketControl!=nil||!resolver.Server.IsValid()||resolver.Server.Port()==0||!resolver.Source.IsValid()||resolver.Source.Is4()!=resolver.Server.Addr().Is4()||resolver.ServerName==""{return nil,bad}
 lookup:=func(ctx context.Context,host string)([]netip.Addr,error){
  index,e:=network.BestInterface(resolver.Server.Addr());if e!=nil{return nil,bad}
  physical,e:=guard.Interface(index);if e!=nil{return nil,bad}
  binding,e:=network.NewInterfaceBinding(index,resolver.Source);if e!=nil{return nil,bad}
  ep:=guard.DualEndpoint{Address:resolver.Server,Transports:guard.TransportTCP,Physical:physical}
  var answers []netip.Addr
  e=g.WithBootstrap(ctx,ep,func(verify func(context.Context,netip.AddrPort)error)error{
   r:=resolver
   r.SocketControl=binding.Control
   r.Authorize=func(c context.Context,a netip.AddrPort)error{
    if e:=verify(c,a);e!=nil{return bad}
    if e:=binding.Verify(c,a.Addr());e!=nil{return bad}
    i,e:=network.BestInterface(a.Addr());if e!=nil||i!=index{return bad}
    id,e:=guard.Interface(i);if e!=nil||id!=physical{return bad}
    return nil
   }
   var e error;answers,e=r.Lookup(ctx,host);return e
  })
  if e!=nil||ctx.Err()!=nil{return nil,bad};return answers,nil
 }
 return NewEndpointBootstrap(dns,lookup)
}
