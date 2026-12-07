package session

import(
 "encoding/json"
 "errors"
 "net/netip"
 "strings"
)

// TunnelSource chooses a configured source address from the validated
// engine configuration, not from arbitrary local adapters or user IPC.
// Multiple eligible addresses are rejected rather than silently selecting
// an ambiguous source. IPv4 and IPv6 are independently selected.
func(p Plan)TunnelSource(family4 bool)(netip.Addr,error){
 bad:=errors.New("configured tunnel source unavailable")
 var values []string
 switch p.target.Engine{
 case "AmneziaWG","WireGuard":
  inInterface:=false
  for _,line:=range strings.Split(strings.TrimPrefix(p.config,"\ufeff"),"\n"){
   line=strings.TrimSpace(line)
   if strings.HasPrefix(line,"["){inInterface=strings.EqualFold(line,"[Interface]");continue}
   if !inInterface{continue}
   key,value,ok:=strings.Cut(line,"=")
   if ok&&strings.EqualFold(strings.TrimSpace(key),"Address"){values=append(values,strings.Split(value,",")...)}
  }
 case "sing-box":
  var cfg struct{Inbounds []struct{Type string;Name string `json:"interface_name"`;Address []string}}
  if json.Unmarshal([]byte(p.config),&cfg)!=nil||len(cfg.Inbounds)!=1||cfg.Inbounds[0].Type!="tun"||cfg.Inbounds[0].Name!="SecureTunnelProxy"{return netip.Addr{},bad}
  values=cfg.Inbounds[0].Address
 default:return netip.Addr{},bad
 }
 var result netip.Addr
 for _,v:=range values{
  prefix,e:=netip.ParsePrefix(strings.TrimSpace(v));if e!=nil{return netip.Addr{},bad}
  ip:=prefix.Addr()
  if ip.Is4()!=family4{continue}
  if ip.IsUnspecified()||ip.IsLoopback()||ip.IsMulticast()||ip.IsLinkLocalUnicast()||ip.Is4In6()||ip.Zone()!=""||result.IsValid(){return netip.Addr{},bad}
  result=ip
 }
 if !result.IsValid(){return netip.Addr{},bad}
 return result,nil
}
