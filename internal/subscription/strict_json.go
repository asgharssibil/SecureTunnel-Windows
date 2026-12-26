package subscription
import(
 "encoding/json"
 "errors"
 "net"
 "net/url"
 "net/netip"
 "strconv"
 "strings"
 "unicode/utf8"
 "securetunnel/windows/internal/engine"
)
var errJSON=errors.New("invalid or unsupported server JSON")

// Untrusted configuration is translated to portable links. Never forward a
// complete routing policy, local file reference or executable to an engine.
func unique(d *json.Decoder,depth int)bool{
 if depth>16{return false}
 tok,e:=d.Token();if e!=nil{return false}
 switch tok{
 case json.Delim('{'):
  keys:=map[string]bool{}
  for d.More(){t,e:=d.Token();k,ok:=t.(string);if e!=nil||!ok||k!=strings.ToLower(k)||keys[k]||len(keys)>=100{return false};keys[k]=true;if !unique(d,depth+1){return false}}
 case json.Delim('['):
  for d.More(){if !unique(d,depth+1){return false}}
 default:return tok!=nil
 }
 _,e=d.Token();return e==nil
}
type safeServer struct{
 Type,Tag,Server,UUID,Flow,Method,Password string
 Port uint16 `json:"server_port"`
 TLS struct{
  Enabled bool
  Name string `json:"server_name"`
  UTLS struct{Enabled bool;Fingerprint string}
  Reality struct{Enabled bool;Key string `json:"public_key"`;ID string `json:"short_id"`}
 }
 Transport struct{ Type,Path string; Service string `json:"service_name"`; Headers struct{Host string} }
}
func serversJSON(s string)(Result,error){
 var r Result
 if len(s)>1048576||!utf8.ValidString(s)||!json.Valid([]byte(s))||!unique(json.NewDecoder(strings.NewReader(s)),0){return r,errJSON}
 var list []safeServer
 var envelope struct{Outbounds []safeServer}
 dec:=json.NewDecoder(strings.NewReader(s));dec.DisallowUnknownFields()
 if strings.HasPrefix(s,"["){if dec.Decode(&list)!=nil{return r,errJSON}}else{
  var obj map[string]json.RawMessage
  if json.Unmarshal([]byte(s),&obj)!=nil{return r,errJSON}
  if obj["outbounds"]!=nil{if dec.Decode(&envelope)!=nil{return r,errJSON};list=envelope.Outbounds}else{var v safeServer;if dec.Decode(&v)!=nil{return r,errJSON};list=[]safeServer{v}}
 }
 if len(list)==0||len(list)>MaxEntries{return r,errJSON}
 for _,v:=range list{
  if v.Server==""||v.Port==0||strings.ContainsAny(v.Server,"/ @?#%\r\n\t"){return Result{},errJSON}
  u:=url.URL{Host:net.JoinHostPort(v.Server,strconv.Itoa(int(v.Port)))}
  switch v.Type{
  case "vless":
   if !v.TLS.Enabled{return Result{},errJSON}
   u.Scheme="vless";u.User=url.User(v.UUID)
   q:=url.Values{};q.Set("security","tls")
   if v.TLS.Reality.Enabled{q.Set("security","reality");q.Set("pbk",v.TLS.Reality.Key);q.Set("sid",v.TLS.Reality.ID)}
   if v.TLS.UTLS.Enabled{q.Set("fp",v.TLS.UTLS.Fingerprint)}
   for k,x:=range map[string]string{"flow":v.Flow,"sni":v.TLS.Name,"type":v.Transport.Type,"path":v.Transport.Path,"host":v.Transport.Headers.Host,"serviceName":v.Transport.Service}{if x!=""{q.Set(k,x)}}
   u.RawQuery=q.Encode()
  case "shadowsocks":
   if v.TLS.Enabled||v.Transport.Type!=""||v.Method==""||v.Password==""{return Result{},errJSON}
   u.Scheme="ss";u.User=url.UserPassword(v.Method,v.Password)
  default:return Result{},errJSON
  }
  a,e:=netip.ParseAddr(v.Server);if e!=nil{a=netip.MustParseAddr("192.0.2.1")}
  raw:=u.String()
  if _,e=engine.CompileProxyLink(raw,a,netip.MustParseAddr("1.1.1.1"));e!=nil{return Result{},errJSON}
  r.Candidates=append(r.Candidates,Candidate{u.Scheme,raw})
 }
 return r,nil
}
