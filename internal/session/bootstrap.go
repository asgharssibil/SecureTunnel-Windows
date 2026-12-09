package session

import(
 "context"
 "encoding/base64"
 "encoding/json"
 "errors"
 "net"
 "net/netip"
 "net/url"
 "strconv"
 "strings"
 "securetunnel/windows/internal/profile"
)

// EndpointSpec contains only the destination, never authentication data.
// TLS SNI and transport Host headers must not become DNS lookup targets.
type EndpointSpec struct{ Host string; Port uint16 }
func canonicalHost(host string)(string,error){
 bad:=errors.New("invalid endpoint host")
 if a,e:=netip.ParseAddr(host);e==nil{
  if !usableEndpointIP(a){return "",bad};return a.String(),nil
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
func usableEndpointIP(a netip.Addr)bool{
 return a.IsValid()&&!a.IsUnspecified()&&!a.IsMulticast()&&!a.IsLoopback()&&!a.IsLinkLocalUnicast()&&!a.Is4In6()&&a.Zone()==""
}
func boundedDecode(s string)([]byte,error){
 for _,enc:=range []*base64.Encoding{base64.StdEncoding,base64.RawStdEncoding,base64.URLEncoding,base64.RawURLEncoding}{
  if b,e:=enc.DecodeString(s);e==nil&&len(b)>0&&len(b)<=65536{return b,nil}
 }
 return nil,errors.New("invalid endpoint encoding")
}
// CandidateEndpoint extracts a single endpoint without any network I/O.
// Validate the ENTIRE configuration through Compile before invoking a
// resolver. The synthetic address below is used only for validation,
// never as a real destination, never returned as the resolution.
func CandidateEndpoint(protocol,raw string)(EndpointSpec,error){
 bad:=errors.New("invalid candidate endpoint")
 if len(raw)==0||len(raw)>profile.MaxSize{return EndpointSpec{},bad}
 var host,port string
 switch protocol{
 case "WireGuard","AmneziaWG":
  w,e:=profile.ParseWire(raw,protocol=="AmneziaWG");if e!=nil||w.Engine()!=protocol{return EndpointSpec{},bad}
  peers,count:=0,0
  for _,line:=range strings.Split(strings.TrimPrefix(raw,"\ufeff"),"\n"){
   line=strings.TrimSpace(line)
   if strings.EqualFold(line,"[Peer]"){peers++}
   k,v,ok:=strings.Cut(line,"=");if !ok||!strings.EqualFold(strings.TrimSpace(k),"endpoint"){continue}
   count++;host,port,e=net.SplitHostPort(strings.TrimSpace(v));if e!=nil{return EndpointSpec{},bad}
  }
  if peers!=1||count!=1{return EndpointSpec{},bad}
 case "vmess":
  if len(raw)>65536||!strings.HasPrefix(raw,"vmess://"){return EndpointSpec{},bad}
  b,e:=boundedDecode(strings.TrimPrefix(raw,"vmess://"));if e!=nil{return EndpointSpec{},bad}
  var v map[string]json.RawMessage;if json.Unmarshal(b,&v)!=nil{return EndpointSpec{},bad}
  if json.Unmarshal(v["add"],&host)!=nil{return EndpointSpec{},bad}
  if json.Unmarshal(v["port"],&port)!=nil{var n json.Number;if json.Unmarshal(v["port"],&n)!=nil{return EndpointSpec{},bad};port=n.String()}
 case "ss":
  if len(raw)>65536||!strings.HasPrefix(raw,"ss://"){return EndpointSpec{},bad}
  body:=strings.SplitN(strings.TrimPrefix(raw,"ss://"),"#",2)[0]
  if !strings.Contains(body,"@"){b,e:=boundedDecode(body);if e!=nil{return EndpointSpec{},bad};body=string(b)}
  u,e:=url.Parse("ss://"+body);if e!=nil{return EndpointSpec{},bad};host,port=u.Hostname(),u.Port()
 case "vless","trojan","hysteria2","tuic":
  if len(raw)>65536{return EndpointSpec{},bad}
  u,e:=url.Parse(raw);if e!=nil{return EndpointSpec{},bad}
  if u.Scheme!=protocol&&!(protocol=="hysteria2"&&u.Scheme=="hy2"){return EndpointSpec{},bad}
  host,port=u.Hostname(),u.Port()
  if port==""&&protocol=="hysteria2"{port="443"}
 default:return EndpointSpec{},bad
 }
 h,e:=canonicalHost(host);if e!=nil{return EndpointSpec{},bad}
 n,e:=strconv.ParseUint(port,10,16);if e!=nil||n==0{return EndpointSpec{},bad}
 ip,e:=netip.ParseAddr(h);if e!=nil{ip=netip.MustParseAddr("192.0.2.1")}
 p,e:=Compile("00000000000000000000000000000000",protocol,raw,ip,netip.MustParseAddr("192.0.2.53"))
 if e!=nil||p.Endpoint().Port()!=uint16(n){return EndpointSpec{},bad}
 return EndpointSpec{h,uint16(n)},nil
}

// HostLookup is an explicitly trusted service resolver, not the OS default
// resolver. Implementations must perform queries only under their approved
// network guard. An absent resolver rejects hostname-based profiles.
type HostLookup func(context.Context,string)([]netip.Addr,error)
func NewEndpointBootstrap(dns netip.Addr,lookup HostLookup) (Bootstrap,error){
 if !usableEndpointIP(dns){return nil,errors.New("invalid tunnel DNS policy")}
 return func(ctx context.Context,protocol,raw string)(netip.Addr,netip.Addr,error){
  bad:=errors.New("endpoint resolution unavailable")
  if ctx.Err()!=nil{return netip.Addr{},netip.Addr{},bad}
  endpoint,e:=CandidateEndpoint(protocol,raw);if e!=nil{return netip.Addr{},netip.Addr{},bad}
  if ctx.Err()!=nil{return netip.Addr{},netip.Addr{},bad}
  if ip,e:=netip.ParseAddr(endpoint.Host);e==nil{return ip,dns,nil}
  if lookup==nil{return netip.Addr{},netip.Addr{},bad}
  answers,e:=lookup(ctx,endpoint.Host)
  if e!=nil||ctx.Err()!=nil||len(answers)==0||len(answers)>32{return netip.Addr{},netip.Addr{},bad}
  var first netip.Addr
  for _,a:=range answers{
   if !usableEndpointIP(a){continue}
   if a.Is4(){return a,dns,nil};if !first.IsValid(){first=a}
  }
  if first.IsValid(){return first,dns,nil};return netip.Addr{},netip.Addr{},bad
 },nil
}
