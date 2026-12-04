package engine

import(
 "encoding/base64"
 "encoding/hex"
 "encoding/json"
 "errors"
 "net/netip"
 "net/url"
 "strconv"
 "strings"
)

func decodeLink(s string)([]byte,error){
 for _,enc:=range []*base64.Encoding{base64.StdEncoding,base64.RawStdEncoding,base64.URLEncoding,base64.RawURLEncoding}{
  if b,e:=enc.DecodeString(s);e==nil&&len(b)>0&&len(b)<=65536{return b,nil}
 }
 return nil,errors.New("invalid encoded link")
}
func uuid(s string)bool{
 if len(s)!=36||s[8]!='-'||s[13]!='-'||s[18]!='-'||s[23]!='-'{return false}
 b,e:=hex.DecodeString(strings.ReplaceAll(s,"-",""));return e==nil&&len(b)==16
}
func clean(s string,max int)bool{return len(s)>0&&len(s)<=max&&!strings.ContainsAny(s,"\x00\r\n")}
func serverMatches(host string,ip netip.Addr)bool{
 if !clean(host,253)||strings.ContainsAny(host," /\\"){return false}
 if a,e:=netip.ParseAddr(host);e==nil{return a==ip}
 return !strings.Contains(host,":")
}
func tlsOptions(host,sni,alpn string)(map[string]any,error){
 if sni==""{sni=host}
 if !clean(sni,253)||strings.ContainsAny(sni," /\\:"){return nil,errors.New("invalid TLS identity")}
 t:=map[string]any{"enabled":true,"server_name":sni,"insecure":false}
 if alpn!=""{
  values:=strings.Split(alpn,",");for _,a:=range values{if a!="h2"&&a!="h3"&&a!="http/1.1"{return nil,errors.New("unsupported ALPN")}}
  t["alpn"]=values
 }
 return t,nil
}
func transport(out map[string]any,typ,path,host,service string)bool{
 switch typ{
 case "","tcp":return path==""&&host==""&&service==""
 case "ws":
  if service!=""{return false};if path==""{path="/"};if !strings.HasPrefix(path,"/")||!clean(path,4096){return false}
  tr:=map[string]any{"type":"ws","path":path};if host!=""{if !clean(host,253){return false};tr["headers"]=map[string]string{"Host":host}};out["transport"]=tr;return true
 case "grpc":
  if path!=""||host!=""||!clean(service,4096){return false};out["transport"]=map[string]any{"type":"grpc","service_name":service};return true
 }
 return false
}
// CompileProxyLink compiles a restricted, validated single-server profile.
// It deliberately rejects unsupported parameters, insecure TLS, port hopping,
// executable plugins and imported raw JSON; no unapproved DNS lookup occurs.
func CompileProxyLink(raw string,resolved,dns netip.Addr)(string,error){
 bad:=errors.New("unsupported or invalid proxy policy")
 if len(raw)==0||len(raw)>65536||!validUnicast(resolved)||!validUnicast(dns){return "",bad}
 if strings.HasPrefix(raw,"vless://"){return CompileVLESS(raw,resolved,dns)}
 if strings.HasPrefix(raw,"vmess://"){return compileVMess(raw,resolved,dns)}
 if strings.HasPrefix(raw,"ss://"){return compileSS(raw,resolved,dns)}
 u,e:=url.Parse(raw)
 if e!=nil||u.User==nil||u.Opaque!=""||(u.Path!=""&&u.Path!="/")||!serverMatches(u.Hostname(),resolved){return "",bad}
 q,e:=url.ParseQuery(u.RawQuery);if e!=nil{return "",bad}
 allow:=map[string]bool{"sni":true,"alpn":true}
 switch u.Scheme{
 case "trojan":for _,v:=range []string{"security","type","path","host","serviceName"}{allow[v]=true}
 case "hysteria2","hy2":allow["obfs"]=true;allow["obfs-password"]=true
 case "tuic":allow["congestion_control"]=true;allow["udp_relay_mode"]=true
 default:return "",bad
 }
 for k,v:=range q{if !allow[k]||len(v)!=1||!clean(v[0],4096){return "",bad}}
 port:=u.Port();if port==""&&(u.Scheme=="hy2"||u.Scheme=="hysteria2"){port="443"}
 n,e:=strconv.ParseUint(port,10,16);if e!=nil||n==0{return "",bad}
 tls,e:=tlsOptions(u.Hostname(),q.Get("sni"),q.Get("alpn"));if e!=nil{return "",bad}
 out:=map[string]any{"type":u.Scheme,"tag":"proxy","server":resolved.String(),"server_port":n,"tls":tls}
 user:=u.User.Username();pass,hasPass:=u.User.Password()
 if !clean(user,4096){return "",bad}
 switch u.Scheme{
 case "trojan":
  if hasPass||q.Get("security")!=""&&q.Get("security")!="tls"{return "",bad}
  out["password"]=user
  if !transport(out,q.Get("type"),q.Get("path"),q.Get("host"),q.Get("serviceName")){return "",bad}
 case "hy2","hysteria2":
  if hasPass{if !clean(pass,4096){return "",bad};user+=":"+pass}
  out["type"]="hysteria2";out["password"]=user
  if q.Get("obfs")!=""{if q.Get("obfs")!="salamander"||!clean(q.Get("obfs-password"),4096){return "",bad};out["obfs"]=map[string]any{"type":"salamander","password":q.Get("obfs-password")}}else if q.Has("obfs-password"){return "",bad}
 case "tuic":
  if !uuid(user)||!hasPass||!clean(pass,4096){return "",bad}
  out["uuid"]=user;out["password"]=pass
  if s:=q.Get("congestion_control");s!=""{if s!="bbr"&&s!="cubic"&&s!="new_reno"{return "",bad};out["congestion_control"]=s}
  if s:=q.Get("udp_relay_mode");s!=""{if s!="native"&&s!="quic"{return "",bad};out["udp_relay_mode"]=s}
 }
 return compileProxyPolicy(out,dns)
}
func compileSS(raw string,resolved,dns netip.Addr)(string,error){
 bad:=errors.New("unsupported Shadowsocks profile")
 // SIP002: either percent-encoded method:password or base64 user info;
 // older all-in-one base64 form is parsed without accepting plugins.
 body:=strings.SplitN(strings.TrimPrefix(raw,"ss://"),"#",2)[0]
 if !strings.Contains(body,"@"){b,e:=decodeLink(body);if e!=nil{return "",bad};body=string(b)}
 u,e:=url.Parse("ss://"+body)
 if e!=nil||u.User==nil||u.RawQuery!=""||(u.Path!=""&&u.Path!="/")||!serverMatches(u.Hostname(),resolved){return "",bad}
 method,pass:=u.User.Username(),""
 if p,ok:=u.User.Password();ok{pass=p}else{b,e:=decodeLink(method);if e!=nil{return "",bad};var ok bool;method,pass,ok=strings.Cut(string(b),":");if !ok{return "",bad}}
 switch method{case "aes-128-gcm","aes-192-gcm","aes-256-gcm","chacha20-ietf-poly1305","xchacha20-ietf-poly1305","2022-blake3-aes-128-gcm","2022-blake3-aes-256-gcm","2022-blake3-chacha20-poly1305":default:return "",bad}
 n,e:=strconv.ParseUint(u.Port(),10,16);if e!=nil||n==0||!clean(pass,4096){return "",bad}
 return compileProxyPolicy(map[string]any{"type":"shadowsocks","tag":"proxy","server":resolved.String(),"server_port":n,"method":method,"password":pass},dns)
}
func compileVMess(raw string,resolved,dns netip.Addr)(string,error){
 bad:=errors.New("unsupported VMess profile")
 b,e:=decodeLink(strings.TrimPrefix(raw,"vmess://"));if e!=nil{return "",bad}
 var v map[string]json.RawMessage;if json.Unmarshal(b,&v)!=nil||v==nil{return "",bad}
 allow:=map[string]bool{"v":true,"ps":true,"add":true,"port":true,"id":true,"aid":true,"scy":true,"net":true,"type":true,"host":true,"path":true,"tls":true,"sni":true,"alpn":true}
 for k:=range v{if !allow[k]{return "",bad}}
 field:=func(k string)string{var s string;if json.Unmarshal(v[k],&s)==nil{return s};var n json.Number;if json.Unmarshal(v[k],&n)==nil{return n.String()};return ""}
 if !serverMatches(field("add"),resolved)||!uuid(field("id"))||(field("aid")!=""&&field("aid")!="0")||field("tls")!="tls"||(field("type")!=""&&field("type")!="none"){return "",bad}
 n,e:=strconv.ParseUint(field("port"),10,16);if e!=nil||n==0{return "",bad}
 sec:=field("scy");if sec==""{sec="auto"};if sec!="auto"&&sec!="aes-128-gcm"&&sec!="chacha20-poly1305"{return "",bad}
 tls,e:=tlsOptions(field("add"),field("sni"),field("alpn"));if e!=nil{return "",bad}
 out:=map[string]any{"type":"vmess","tag":"proxy","server":resolved.String(),"server_port":n,"uuid":field("id"),"security":sec,"alter_id":0,"tls":tls}
 path,host,service:=field("path"),field("host"),"";if field("net")=="grpc"{service=path;path=""}
 if !transport(out,field("net"),path,host,service){return "",bad}
 return compileProxyPolicy(out,dns)
}
