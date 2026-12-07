// Package session binds a validated profile to explicit numeric endpoints.
// It does not resolve DNS, authorize a user, or prove system-wide protection.
package session

import (
 "encoding/hex"
 "encoding/json"
 "errors"
 "net/netip"
 "strings"
 "securetunnel/windows/internal/engine"
 "securetunnel/windows/internal/lifecycle"
 "securetunnel/windows/internal/profile"
)

type Plan struct {
 target lifecycle.Profile
 endpoint netip.AddrPort
 tcp,udp bool
 config string
 original,protocol string
 dns netip.Addr
 splitMode engine.SplitMode
 splitPaths string
}
func(p Plan)Target()lifecycle.Profile{return p.target}
func(p Plan)Endpoint()netip.AddrPort{return p.endpoint}
func(p Plan)Transport()(tcp,udp bool){return p.tcp,p.udp}
func(p Plan)String()string{return "Validated connection plan (redacted)"}

// FullTunnel reports whether the compiled plan installs a default route over
// its tunnel adapter. Proxy plans always do (auto_route); a WireGuard or
// AmneziaWG plan does only when its AllowedIPs cover a default route. The
// route probe uses this so a deliberately split tunnel is not rejected for
// not owning the default route.
func(p Plan)FullTunnel()bool{
 if p.target.Engine=="sing-box"{return strings.Contains(p.config,`"auto_route":true`)}
 for _,line:=range strings.Split(p.config,"\n"){
  k,v,ok:=strings.Cut(line,"=")
  if !ok||!strings.EqualFold(strings.TrimSpace(k),"AllowedIPs"){continue}
  for _,item:=range strings.Split(v,","){
   item=strings.TrimSpace(item)
   if item=="0.0.0.0/0"||item=="::/0"{return true}
  }
 }
 return false
}
func(p Plan)GoString()string{return p.String()}

func validID(s string)bool{
 b,e:=hex.DecodeString(s)
 return e==nil&&len(b)==16&&s==strings.ToLower(s)
}
// Compile never accepts a privileged raw sing-box JSON document, command,
// executable path or network resolver from IPC. Resolved and dns must be
// supplied by the trusted bootstrap policy, not accepted from a remote link.
func Compile(id,protocol,raw string,resolved,dns netip.Addr)(Plan,error){
 bad:=errors.New("connection plan rejected")
 if !validID(id){return Plan{},bad}
 p:=Plan{target:lifecycle.Profile{ID:id},original:raw,protocol:protocol,dns:dns}
 switch protocol{
 case "AmneziaWG","WireGuard":
  w,ep,e:=profile.ResolveWireEndpoint(raw,protocol=="AmneziaWG",resolved)
  if e!=nil||w.Engine()!=protocol{return Plan{},bad}
  p.target.Engine=protocol;p.endpoint=ep;p.udp=true;p.config=w.Original()
 case "vless","vmess","trojan","ss","hysteria2","tuic":
  cfg,e:=engine.CompileProxyLink(raw,resolved,dns);if e!=nil{return Plan{},bad}
  // Read only the trusted compiler's result; no separate parsing of the
  // endpoint can accidentally disagree with the actual outbound.
  var c struct{Outbounds []struct{Type string;Server string;Port uint16 `json:"server_port"`} `json:"outbounds"`}
  if json.Unmarshal([]byte(cfg),&c)!=nil||len(c.Outbounds)!=1{return Plan{},bad}
  o:=c.Outbounds[0];ip,e:=netip.ParseAddr(o.Server)
  if e!=nil||ip!=resolved||o.Port==0{return Plan{},bad}
  expected:=protocol;if protocol=="ss"{expected="shadowsocks"}
  if o.Type!=expected{return Plan{},bad}
  p.target.Engine="sing-box";p.endpoint=netip.AddrPortFrom(ip,o.Port);p.config=cfg
  switch o.Type{case "hysteria2","tuic":p.udp=true;case "shadowsocks":p.tcp=true;p.udp=true;default:p.tcp=true}
 default:return Plan{},bad
 }
 return p,nil
}
