package profile
import("errors";"net";"net/netip";"strings")
// ResolveWireEndpoint replaces only the endpoint value of a single-peer
// native profile with a caller-provided, already resolved IP. It does not
// alter AWG extensions, keys, DNS or allowed routes. The original remains in
// the vault. Multi-peer plans need multiple independently guarded endpoints.
func ResolveWireEndpoint(raw string,forceAWG bool,resolved netip.Addr)(Wire,netip.AddrPort,error){
 bad:=errors.New("invalid single endpoint plan")
 w,e:=ParseWire(raw,forceAWG);if e!=nil{return Wire{},netip.AddrPort{},e}
 if !resolved.IsValid()||resolved.IsUnspecified()||resolved.IsMulticast()||resolved.IsLoopback()||resolved.IsLinkLocalUnicast()||resolved.Is4In6()||resolved.Zone()!=""{return Wire{},netip.AddrPort{},bad}
 lines:=strings.Split(raw,"\n");peers,count:=0,0;var endpoint netip.AddrPort
 for i,line:=range lines{
  s:=strings.TrimSpace(line);if strings.EqualFold(s,"[Peer]"){peers++}
  k,v,ok:=strings.Cut(s,"=");if !ok||!strings.EqualFold(strings.TrimSpace(k),"endpoint"){continue}
  count++;host,port,e:=net.SplitHostPort(strings.TrimSpace(v));if e!=nil{return Wire{},netip.AddrPort{},bad}
  if ip,e:=netip.ParseAddr(host);e==nil&&ip!=resolved{return Wire{},netip.AddrPort{},bad}
  endpoint,e=netip.ParseAddrPort(net.JoinHostPort(resolved.String(),port));if e!=nil{return Wire{},netip.AddrPort{},bad}
  eq:=strings.IndexByte(line,'=');if eq<0{return Wire{},netip.AddrPort{},bad}
  tail:="";if strings.HasSuffix(line,"\r"){tail="\r"}
  lines[i]=line[:eq+1]+" "+endpoint.String()+tail
 }
 if peers!=1||count!=1{return Wire{},netip.AddrPort{},bad}
 next,e:=ParseWire(strings.Join(lines,"\n"),forceAWG);if e!=nil||next.Engine()!=w.Engine(){return Wire{},netip.AddrPort{},bad}
 return next,endpoint,nil
}
