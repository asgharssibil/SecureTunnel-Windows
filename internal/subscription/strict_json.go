package subscription
import(
 "bytes"
 "encoding/json"
 "securetunnel/windows/internal/session"
 "errors"
 "net"
 "net/url"
 "net/netip"
 "strconv"
 "strings"
 "unicode/utf8"
 "securetunnel/windows/internal/engine"
)
var ErrNoServers=errors.New("no compatible secure outbounds")
var ErrJSON=errors.New("invalid or unsupported server JSON")

// Untrusted configuration is translated to portable links. Never forward a
// complete routing policy, local file reference or executable to an engine.
func unique(d *json.Decoder,depth int)bool{
 if depth>32{return false}
 tok,e:=d.Token();if e!=nil{return false}
 switch tok{
 case json.Delim('{'):
  keys:=map[string]bool{}
  for d.More(){t,e:=d.Token();k,ok:=t.(string);k=strings.ToLower(k);if e!=nil||!ok||keys[k]||len(keys)>=4096{return false};keys[k]=true;if !unique(d,depth+1){return false}}
 case json.Delim('['):
  for d.More(){if !unique(d,depth+1){return false}}
 default:return true
 }
 _,e=d.Token();return e==nil
}
type safeServer struct{
 Type,Tag,Server,UUID,Flow,Method,Password string
 // Decode inert Hiddify metadata but never forward it to sing-box.
 Multiplex json.RawMessage
 TCPFastOpen bool `json:"tcp_fast_open"`
 PacketEncoding string `json:"packet_encoding"`
 DomainStrategy string `json:"domain_strategy"`
 ConnectTimeout string `json:"connect_timeout"`
 TCPMultiPath bool `json:"tcp_multi_path"`
 UDPFragment bool `json:"udp_fragment"`
 Port uint16 `json:"server_port"`
 TLS struct{
  Enabled,Insecure bool
  ALPN []string
  Name string `json:"server_name"`
  UTLS struct{Enabled bool;Fingerprint string}
  Reality struct{Enabled bool;Key string `json:"public_key"`;ID string `json:"short_id"`}
 }
 Transport struct{ Type,Path string; Service string `json:"service_name"`; Headers struct{Host string} }
}
func serversJSON(s string)(Result,error){
 var r Result
 if len(s)>MaxBody||!utf8.ValidString(s)||!json.Valid([]byte(s))||!unique(json.NewDecoder(strings.NewReader(s)),0){return r,ErrJSON}
 // Inspect only the outbounds array. Even seemingly benign top-level
 // fields are never serialized to the vault or the runtime.
 raw:=json.RawMessage(s)
 if strings.HasPrefix(s,"{"){
  var envelope map[string]json.RawMessage
  if json.Unmarshal(raw,&envelope)!=nil{return r,ErrJSON}
  if out,ok:=envelope["outbounds"];ok{raw=out}else{raw=json.RawMessage("["+s+"]")}
 }
 dec:=json.NewDecoder(bytes.NewReader(raw))
 if t,e:=dec.Token();e!=nil||t!=json.Delim('['){return r,ErrJSON}
 for count:=0;dec.More();count++{
  var item json.RawMessage
  if count>=MaxEntries||dec.Decode(&item)!=nil{return Result{},ErrJSON}
  var v safeServer
  d:=json.NewDecoder(bytes.NewReader(item));d.DisallowUnknownFields()
  if len(item)>65536||d.Decode(&v)!=nil{r.Skipped++;continue}
  c,e:=translate(v)
  if e!=nil{r.Skipped++;continue}
  r.Candidates=append(r.Candidates,c)
 }
 if len(r.Candidates)==0{return r,ErrNoServers}
 return r,nil
}
func translate(v safeServer)(Candidate,error){
  if v.TLS.Insecure||v.PacketEncoding!=""&&v.PacketEncoding!="xudp"{return Candidate{},ErrJSON}
  if v.Server==""||v.Port==0||strings.ContainsAny(v.Server,"/ @?#%\r\n\t"){return Candidate{},ErrJSON}
  u:=url.URL{Host:net.JoinHostPort(v.Server,strconv.Itoa(int(v.Port)))}
  switch v.Type{
  case "vless":
   if !v.TLS.Enabled{return Candidate{},ErrJSON}
   u.Scheme="vless";u.User=url.User(v.UUID)
   q:=url.Values{};q.Set("security","tls")
   if len(v.TLS.ALPN)>0{q.Set("alpn",strings.Join(v.TLS.ALPN,","))}
   if v.TLS.Reality.Enabled{q.Set("security","reality");q.Set("pbk",v.TLS.Reality.Key);q.Set("sid",v.TLS.Reality.ID)}
   if v.TLS.UTLS.Enabled{q.Set("fp",v.TLS.UTLS.Fingerprint)}
   for k,x:=range map[string]string{"flow":v.Flow,"sni":v.TLS.Name,"type":v.Transport.Type,"path":v.Transport.Path,"host":v.Transport.Headers.Host,"serviceName":v.Transport.Service}{if x!=""{q.Set(k,x)}}
   u.RawQuery=q.Encode()
  case "shadowsocks":
   if v.TLS.Enabled||v.Transport.Type!=""||v.Method==""||v.Password==""{return Candidate{},ErrJSON}
   u.Scheme="ss";u.User=url.UserPassword(v.Method,v.Password)
  default:return Candidate{},ErrJSON
  }
  a,e:=netip.ParseAddr(v.Server);if e!=nil{a=netip.MustParseAddr("192.0.2.1")}
  raw:=u.String()
  if _,e=engine.CompileProxyLink(raw,a,netip.MustParseAddr("1.1.1.1"));e!=nil{return Candidate{},ErrJSON}
  if _,e=session.CandidateEndpoint(u.Scheme,raw);e!=nil{return Candidate{},ErrJSON}
  return Candidate{u.Scheme,raw},nil
}
