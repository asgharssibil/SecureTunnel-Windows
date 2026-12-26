package profile

import (
 "net/netip"
 "strings"
)

// FullWindowsRoutes is a GUI precondition for offering the entire Windows
// scope. Native drivers take AllowedIPs verbatim, so never reinterpret a
// provider's split routes or claim coverage for a missing family.
func FullWindowsRoutes(raw string) bool {
 if _,err:=ParseWire(raw,false);err!=nil{return false}
 var addr4,addr6,def4,def6,peers int
 for _,line:=range strings.Split(raw,"\n"){
  line=strings.TrimSpace(line)
  if strings.EqualFold(line,"[Peer]"){peers++}
  key,value,ok:=strings.Cut(line,"=")
  if !ok{continue}
  key=strings.ToLower(strings.TrimSpace(key))
  if key!="address" && key!="allowedips"{continue}
  for _,part:=range strings.Split(value,","){
   prefix,err:=netip.ParsePrefix(strings.TrimSpace(part))
   if err!=nil||prefix.Addr().Is4In6(){return false}
   if key=="address"{
    if !prefix.Addr().IsGlobalUnicast(){return false}
    if prefix.Addr().Is4(){addr4++}else{addr6++}
   }else if prefix.Bits()==0&&prefix.Addr().IsUnspecified(){
    if prefix.Addr().Is4(){def4++}else{def6++}
   }
  }
 }
 return addr4==1&&addr6==1&&def4==1&&def6==1&&peers==1
}
