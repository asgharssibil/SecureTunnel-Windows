package subscription
import("testing";"strings";"encoding/base64")
func TestRestrictedJSON(t *testing.T){
 server:=`{"type":"vless","server":"vpn.example.com","server_port":443,"uuid":"11111111-2222-4333-8444-555555555555","tls":{"enabled":true,"server_name":"vpn.example.com"}}`
 for _,s:=range []string{server,base64.StdEncoding.EncodeToString([]byte(server)),"["+server+"]",`{"outbounds":[`+server+"]}"}{r,e:=Parse(s);if e!=nil||len(r.Candidates)!=1||r.Candidates[0].Protocol()!="vless"{t.Fatal("valid server rejected")}}
 for _,s:=range []string{`{"outbounds":[]}`,`{"outbounds":[{"type":"direct"}]}`,strings.Replace(server,"443","0",1),strings.Replace(server,"443",`443,"server_port":13`,1),strings.Replace(server,"true",`true,"insecure":true`,1),strings.Replace(server,"true","false",1),strings.Replace(server,"443",`443,"detour":"direct"`,1)}{if _,e:=Parse(s);e==nil{t.Fatal("unsafe config accepted")}}
}
