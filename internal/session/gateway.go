package session
import(
 "encoding/json"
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
 "inbounds":[]obj{
  {"type":"shadowsocks","listen":"10.77.0.1","listen_port":7890,"network":"tcp","method":"aes-256-gcm","password":secret,"tag":"guest"},
  {"type":"socks","listen":"127.0.0.1","listen_port":port,"users":[]obj{{"username":"probe","password":probe}},"tag":"check"},
 }}
 switch p.target.Engine{
 case "sing-box":
  var input struct{Outbounds []obj}
  if json.Unmarshal([]byte(p.config),&input)!=nil||len(input.Outbounds)!=1{return "",bad}
  out:=input.Outbounds[0]
  if out["tag"]!="proxy"||out["server"]!=p.endpoint.Addr().String()||out["type"]=="direct"{return "",bad}
  cfg["outbounds"]=input.Outbounds
 case "WireGuard":
  fields:=map[string]string{}
  for _,line:=range strings.Split(p.config,"\n"){
   k,v,ok:=strings.Cut(strings.TrimSpace(line),"=");if !ok{continue}
   fields[strings.ToLower(strings.TrimSpace(k))]=strings.TrimSpace(v)
  }
  var addresses,routes []string
  for _,v:=range strings.Split(fields["address"],","){if _,e:=netip.ParsePrefix(strings.TrimSpace(v));e!=nil{return "",bad};addresses=append(addresses,strings.TrimSpace(v))}
  full:=false
  for _,v:=range strings.Split(fields["allowedips"],","){v=strings.TrimSpace(v);if v=="0.0.0.0/0"{full=true};routes=append(routes,v)}
  if !full{return "",bad}
  peer:=obj{"address":p.endpoint.Addr().String(),"port":p.endpoint.Port(),"public_key":fields["publickey"],"allowed_ips":routes}
  if k:=fields["presharedkey"];k!=""{peer["pre_shared_key"]=k}
  cfg["endpoints"]=[]obj{{"type":"wireguard","tag":"proxy","system":false,"address":addresses,"private_key":fields["privatekey"],"peers":[]obj{peer}}}
 default:return "",bad
 }
 b,e:=json.Marshal(cfg);return string(b),e
}
