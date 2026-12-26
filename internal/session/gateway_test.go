package session
import("encoding/json";"net/netip";"strings";"testing")
func TestGuestNoDirect(t *testing.T){
 p,e:=Compile(strings.Repeat("a",32),"vless","vless://11111111-2222-4333-8444-555555555555@vpn.example.test:443?security=tls",netip.MustParseAddr("192.0.2.1"),netip.MustParseAddr("1.1.1.1"))
 if e!=nil{t.Fatal(e)}
 c,e:=p.Gateway(strings.Repeat("a",64),strings.Repeat("b",64),12345)
 var m struct{Inbounds,Outbounds []map[string]any}
 if e!=nil||json.Unmarshal([]byte(c),&m)!=nil||len(m.Inbounds)!=2||len(m.Outbounds)!=1||m.Outbounds[0]["type"]!="vless"||strings.Contains(c,"auto_route")||strings.Contains(c,"\\"direct\\""){t.Fatal("unexpected VM-only route")}
 if _,e=p.Gateway("","",22);e==nil{t.Fatal("bad gateway accepted")}
}
