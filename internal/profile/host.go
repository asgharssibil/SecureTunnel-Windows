package profile

import (
 "errors"
 "net/netip"
 "strings"
)

// CanonicalHost validates a literal address or ASCII DNS name without resolving it.
func CanonicalHost(host string)(string,error){
 bad:=errors.New("invalid endpoint host")
 if a,e:=netip.ParseAddr(host);e==nil{
  if !UsableEndpointIP(a){return "",bad};return a.String(),nil
 }
 host=strings.ToLower(strings.TrimSuffix(host,"."))
 if len(host)==0||len(host)>253{return "",bad}
 letter:=false
 for _,label:=range strings.Split(host,"."){
  if len(label)==0||len(label)>63||label[0]=='-'||label[len(label)-1]=='-'{return "",bad}
  for _,c:=range label{
   if c>='a'&&c<='z'{letter=true}else if !(c>='0'&&c<='9'||c=='-'){return "",bad}
  }
 }
 if !letter{return "",bad};return host,nil
}
func UsableEndpointIP(a netip.Addr)bool{
 return a.IsValid()&&!a.IsUnspecified()&&!a.IsMulticast()&&!a.IsLoopback()&&!a.IsLinkLocalUnicast()&&!a.Is4In6()&&a.Zone()==""
}
