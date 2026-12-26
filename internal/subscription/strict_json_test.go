package subscription
import("testing";"strings";"encoding/base64")
func TestRestrictedJSON(t *testing.T){
 server:=`{"type":"vless","server":"vpn.example.com","server_port":443,"uuid":"11111111-2222-4333-8444-555555555555","tls":{"enabled":true,"server_name":"vpn.example.com"}}`
 for _,s:=range []string{server,base64.StdEncoding.EncodeToString([]byte(server)),"["+server+"]",`{"outbounds":[`+server+"]}"}{r,e:=Parse(s);if e!=nil||len(r.Candidates)!=1||r.Candidates[0].Protocol()!="vless"{t.Fatal("valid server rejected")}}
 for _,s:=range []string{`{"outbounds":[]}`,`{"outbounds":[{"type":"direct"}]}`,strings.Replace(server,"443","0",1),strings.Replace(server,"443",`443,"server_port":13`,1),strings.Replace(server,"true",`true,"insecure":true`,1),strings.Replace(server,"true","false",1),strings.Replace(server,"443",`443,"detour":"direct"`,1)}{if _,e:=Parse(s);e==nil{t.Fatal("unsafe config accepted")}}
}

func TestFullHiddify(t *testing.T){
 v:=`{"type":"vless","tag":"private","server":"vpn.example.net","server_port":443,"uuid":"11111111-2222-4333-8444-555555555555","tls":{"enabled":true,"insecure":false,"server_name":"vpn.example.net","alpn":["h2"]},"packet_encoding":"xudp","transport":{"type":"ws","headers":{"Host":"vpn.example.net"}}}`
 ss:=`{"type":"shadowsocks","server":"2001:db8::3","server_port":444,"method":"aes-256-gcm","password":"testing"}`
 mixed:=`{"route":{"final":"direct"},"dns":{"servers":[{"address":"bad"}]},"inbounds":[{"listen":"0.0.0.0"}],"experimental":null,"outbounds":[{"type":"selector"},{"type":"direct"},`+v+","+strings.Replace(v,"false","true",1)+","+ss+"]}"
 for _,raw:=range []string{mixed,base64.RawStdEncoding.EncodeToString([]byte(mixed))}{
  r,e:=Parse(raw);if e!=nil||len(r.Candidates)!=2||r.Skipped!=3{t.Fatal("mixed subscription extraction failed")}
  for _,c:=range r.Candidates{if strings.Contains(c.Original(),"private")||strings.Contains(c.Original(),"direct"){t.Fatal("policy retained")}}
 }
 for _,raw:=range []string{strings.Replace(mixed,"443","443,\"Server_Port\":80",1),strings.ReplaceAll(v,"vpn.example.net","bad..name"),strings.ReplaceAll(v,"vpn.example.net","127.0.0.1"),strings.Replace(v,"443","443,\"bind_interface\":\"Ethernet\"",1)}{
  if _,err:=Parse(raw);err==nil{t.Fatal("invalid configuration accepted")}
 }
}
