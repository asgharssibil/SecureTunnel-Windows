package engine

import(
 "encoding/hex"
 "encoding/json"
 "errors"
 "net/netip"
 "net/url"
 "strconv"
 "strings"
)
// CompileVLESS accepts an explicitly resolved server IP, not a new DNS lookup.
// All input is data; arbitrary JSON, insecure TLS and unknown query parameters
// are refused. The resulting policy is a development TUN candidate, not proof
// of a protected system. The resolver must supply a trusted IP and WFP must
// permit only this endpoint and the verified tunnel path.
func CompileVLESS(raw string,resolved, dns netip.Addr)(string,error){
 bad:=errors.New("unsupported or invalid VLESS policy")
 if len(raw)==0||len(raw)>65536||!validUnicast(resolved)||!validUnicast(dns){return "",bad}
 u,e:=url.Parse(raw);if e!=nil||u.Scheme!="vless"||u.Hostname()==""||u.User==nil||u.Opaque!=""||(u.Path!=""&&u.Path!="/"){return "",bad}
 if _,ok:=u.User.Password();ok{return "",bad}
 id:=u.User.Username();if len(id)!=36||id[8]!='-'||id[13]!='-'||id[18]!='-'||id[23]!='-'{return "",bad}
 if b,e:=hex.DecodeString(strings.ReplaceAll(id,"-",""));e!=nil||len(b)!=16{return "",bad}
 if ip,e:=netip.ParseAddr(u.Hostname());e==nil&&ip!=resolved{return "",bad}
 port,e:=strconv.ParseUint(u.Port(),10,16);if e!=nil||port==0{return "",bad}
 q,e:=url.ParseQuery(u.RawQuery);if e!=nil{return "",bad}
 allowed:=map[string]bool{"type":true,"security":true,"encryption":true,"sni":true,"fp":true,"pbk":true,"sid":true,"flow":true,"path":true,"host":true,"serviceName":true,"alpn":true,"headerType":true}
 for k,v:=range q{if !allowed[k]||len(v)!=1||len(v[0])>4096||strings.ContainsAny(v[0],"\r\n\x00"){return "",bad}}
 if v:=q.Get("encryption");v!=""&&v!="none"{return "",bad}
 if v:=q.Get("headerType");v!=""&&v!="none"{return "",bad}
 security:=q.Get("security");if security!="tls"&&security!="reality"{return "",bad}
 serverName:=q.Get("sni");if serverName==""{serverName=u.Hostname()}
 if strings.ContainsAny(serverName," /\\:")||len(serverName)>253{return "",bad}
 tls:=map[string]any{"enabled":true,"server_name":serverName,"insecure":false}
 if fp:=q.Get("fp");fp!=""{switch fp{case "chrome","firefox","safari","ios","android","edge","random","randomized":tls["utls"]=map[string]any{"enabled":true,"fingerprint":fp};default:return "",bad}}
 if a:=q.Get("alpn");a!=""{v:=strings.Split(a,",");for _,p:=range v{if p!="h2"&&p!="http/1.1"&&p!="h3"{return "",bad}};tls["alpn"]=v}
 if security=="reality"{
  pbk,sid:=q.Get("pbk"),q.Get("sid");if len(pbk)!=43||len(sid)>16||len(sid)%2!=0{return "",bad}
  if _,e:=hex.DecodeString(sid);e!=nil{return "",bad}
  for _,c:=range pbk{if !(c>='a'&&c<='z'||c>='A'&&c<='Z'||c>='0'&&c<='9'||c=='-'||c=='_'){return "",bad}}
  if q.Get("fp")==""{return "",bad}
  tls["reality"]=map[string]any{"enabled":true,"public_key":pbk,"short_id":sid}
 }else if q.Has("pbk")||q.Has("sid"){return "",bad}
 out:=map[string]any{"type":"vless","tag":"proxy","server":resolved.String(),"server_port":port,"uuid":id,"tls":tls}
 typ:=q.Get("type");if typ==""{typ="tcp"}
 flow:=q.Get("flow");if flow!=""{if flow!="xtls-rprx-vision"||typ!="tcp"{return "",bad};out["flow"]=flow}
 switch typ{
 case "tcp":if q.Has("path")||q.Has("host")||q.Has("serviceName"){return "",bad}
 case "ws":
  if q.Has("serviceName"){return "",bad}
  p:=q.Get("path");if p==""{p="/"};if !strings.HasPrefix(p,"/"){return "",bad}
  tr:=map[string]any{"type":"ws","path":p};if h:=q.Get("host");h!=""{tr["headers"]=map[string]string{"Host":h}};out["transport"]=tr
 case "grpc":
  if q.Has("path")||q.Has("host")||q.Get("serviceName")==""{return "",bad};out["transport"]=map[string]any{"type":"grpc","service_name":q.Get("serviceName")}
 default:return "",bad
 }
 return compileProxyPolicy(out,dns)
}
func compileProxyPolicy(out map[string]any,dns netip.Addr)(string,error){
 if !validUnicast(dns){return "",errors.New("invalid tunnel DNS")}
 // DNS is sent through the same proxy. No direct fallback, user-supplied
 // routes, controller ports, scripts, local file paths, or remote rulesets.
 cfg:=map[string]any{
  "log":map[string]any{"disabled":true},
  "dns":map[string]any{"servers":[]any{map[string]any{"type":"tcp","tag":"tunnel-dns","server":dns.String(),"server_port":53,"detour":"proxy"}},"final":"tunnel-dns"},
  "inbounds":[]any{map[string]any{"type":"tun","tag":"tun-in","interface_name":"SecureTunnelProxy","address":[]string{"172.29.254.1/30","fd8b:80c8:42d1::1/126"},"auto_route":true,"strict_route":true,"stack":"mixed"}},
  "outbounds":[]any{out},
  "route":map[string]any{"auto_detect_interface":true,"final":"proxy","rules":[]any{map[string]any{"port":53,"action":"hijack-dns"}}},
 }
 b,e:=json.Marshal(cfg);if e!=nil{return "",errors.New("policy encoding failed")};return string(b),nil
}
func validUnicast(a netip.Addr)bool{return a.IsValid()&&!a.IsUnspecified()&&!a.IsMulticast()&&!a.IsLoopback()&&!a.IsLinkLocalUnicast()&&!a.Is4In6()&&a.Zone()==""}
