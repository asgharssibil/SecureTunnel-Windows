//go:build windows && amd64

package guard

import("context";"errors";"net/netip";"sync";"securetunnel/windows/internal/lifecycle")

// WithBootstrap opens only one TCP resolver exception for the dedicated
// service executable. The callback must complete synchronously, use verify
// before and after transfer, and never retain it. No tunnel is permitted.
// A separate journal is required unless the VPN manager exclusively
// serializes this entire call through WithIdleBootstrap.
// This is executable-scoped ALE protection, NOT system-wide leak protection.
func(g *DualScoped)WithBootstrap(ctx context.Context,ep DualEndpoint,run func(func(context.Context,netip.AddrPort)error)error)(err error){
 bad:=errors.New("scoped bootstrap protection unavailable")
 if run==nil||ep.Transports!=TransportTCP||!ep.Address.IsValid()||ep.Address.Port()==0||ctx.Err()!=nil{return bad}
 g.mu.Lock();defer g.mu.Unlock()
 if g.committed!=(lifecycle.Profile{})||g.held!=(lifecycle.Profile{}){return bad}
 // Reestablish block-only policy even on a failed authorization or panic.
 defer func(){if e:=g.applyChecked(nil,nil);e!=nil{err=bad}}()
 if e:=g.applyChecked(nil,nil);e!=nil{return bad}
 if e:=ctx.Err();e!=nil{return bad}
 if e:=g.applyChecked(&ep,nil);e!=nil{return bad}
 var verifyMu sync.Mutex
 active:=true
 defer func(){verifyMu.Lock();active=false;verifyMu.Unlock()}()
 verify:=func(c context.Context,a netip.AddrPort)error{
  verifyMu.Lock();defer verifyMu.Unlock()
  if !active||c.Err()!=nil||ctx.Err()!=nil||a!=ep.Address{return bad}
  if e:=g.call(g.verify,&ep,nil);e!=nil{return bad};return nil
 }
 if e:=verify(ctx,ep.Address);e!=nil{return bad}
 if e:=run(verify);e!=nil{return bad}
 return verify(ctx,ep.Address)
}
