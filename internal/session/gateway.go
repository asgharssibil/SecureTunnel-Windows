package session
import(
 "encoding/json"
 "encoding/base64"
 "encoding/hex"
 "strconv"
 "errors"
 "net/netip"
 "strings"
)
type obj=map[string]any
// Construct a fresh host policy. Never reuse imported inbounds, DNS or route
// rules. Neither listener has a direct outbound. No adapter is made on host.
func (p Plan) Gateway(secret,probe string,port int)(string,error){
 bad:=errors.New("VM gateway not supported")
 if len(secret)!=64||len(probe)!=64||secret==probe||port<1024||port>65535||!p.endpoint.IsValid(){return "",bad}
 cfg:=obj{"log":obj{"disabled":true},"route":obj{"final":"proxy"},
 // A domain carried inside the encrypted relay must never select the
 // system resolver, even when supplied by an administrator in the VM.
 "dns":proxyDNS(),
 "inbounds":[]obj{
  {"type":"shadowsocks","listen":"10.77.0.1","listen_port":7890,"network":"tcp","method":"aes-256-gcm","password":secret,"tag":"guest"},
  {"type":"socks","listen":"127.0.0.1","listen_port":port,"users":[]obj{{"username":"probe","password":probe}},"tag":"check"},
 }}
 if e:=p.attachOutbound(cfg);e!=nil{return "",e}
 b,e:=json.Marshal(cfg);return string(b),e
}
func proxyDNS()obj{
 return obj{"servers":[]obj{{"type":"tcp","tag":"tunnel-dns","server":"1.1.1.1","server_port":53,"detour":"proxy"}},"final":"tunnel-dns"}
}
func (p Plan) attachOutbound(cfg obj)error{
 bad:=errors.New("invalid proxy plan")
 switch p.target.Engine{
 case "sing-box":
  var input struct{Outbounds []obj}
  if json.Unmarshal([]byte(p.config),&input)!=nil||len(input.Outbounds)!=1{return bad}
  out:=input.Outbounds[0]
  if out["tag"]!="proxy"||out["server"]!=p.endpoint.Addr().String()||out["type"]=="direct"{return bad}
  cfg["outbounds"]=input.Outbounds
 case "WireGuard","AmneziaWG":
  var addresses []string
  var head,peer strings.Builder
  mtu:=1280
  full:=false
  for _,line:=range strings.Split(p.config,"\n"){
   line=strings.TrimSpace(line)
   if strings.HasPrefix(line,"#")||strings.HasPrefix(line,";"){continue}
   k,v,ok:=strings.Cut(line,"=");if !ok{continue}
   k=strings.ToLower(strings.TrimSpace(k));v=strings.TrimSpace(v)
   if strings.ContainsAny(v,"\x00\r\n"){return bad}
   switch k{
   case "address":
    for _,x:=range strings.Split(v,","){pr,e:=netip.ParsePrefix(strings.TrimSpace(x));if e!=nil{return bad};addresses=append(addresses,pr.Addr().String())}
   case "mtu":mtu,_=strconv.Atoi(v)
   case "dns","listenport","endpoint":
   case "privatekey","publickey","presharedkey":
    x,e:=base64.StdEncoding.Strict().DecodeString(v);if e!=nil||len(x)!=32{return bad}
    v=hex.EncodeToString(x)
    if k=="privatekey"{head.WriteString("private_key="+v+"\n")}else if k=="publickey"{head.WriteString("public_key="+v+"\n")}else{peer.WriteString("preshared_key="+v+"\n")}
   case "persistentkeepalive":
    if !strings.EqualFold(v,"off"){peer.WriteString("persistent_keepalive_interval="+v+"\n")}
   case "allowedips":
    for _,x:=range strings.Split(v,","){x=strings.TrimSpace(x);if x=="0.0.0.0/0"{full=true};peer.WriteString("allowed_ip="+x+"\n")}
   case "jc","jmin","jmax","s1","s2","s3","s4","h1","h2","h3","h4","i1","i2","i3","i4","i5":
    if p.target.Engine!="AmneziaWG"{return bad}
    head.WriteString(k+"="+v+"\n")
   default:return bad
   }
  }
  if !full||len(addresses)==0{return bad}
  cfg["outbounds"]=[]obj{{"type":"st-guest","tag":"proxy","addresses":addresses,"mtu":mtu,"policy":head.String()+peer.String()+"endpoint="+p.endpoint.String()+"\n"}}
 default:return bad
 }
 return nil
}
