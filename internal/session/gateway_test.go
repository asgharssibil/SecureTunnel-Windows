package session
import("encoding/json";"net/netip";"strings";"testing")
func TestGuestNoDirect(t *testing.T){
 p,e:=Compile(strings.Repeat("a",32),"vless","vless://11111111-2222-4333-8444-555555555555@vpn.example.test:443?security=tls",netip.MustParseAddr("192.0.2.1"),netip.MustParseAddr("1.1.1.1"))
 if e!=nil{t.Fatal(e)}
 locked,e:=p.LockedWindows()
 if e!=nil||!strings.Contains(locked.config,`"dns_address":["1.1.1.1"]`)||!strings.Contains(locked.config,`"action":"hijack-dns"`)||!strings.Contains(locked.config,`"detour":"proxy"`){t.Fatal("locked system DNS not routed through VPN")}
 c,e:=p.Gateway(strings.Repeat("a",64),strings.Repeat("b",64),12345)
 var m struct{Inbounds,Outbounds []map[string]any}
 if e!=nil||json.Unmarshal([]byte(c),&m)!=nil||len(m.Inbounds)!=2||len(m.Outbounds)!=1||m.Outbounds[0]["type"]!="vless"||strings.Contains(c,"auto_route")||strings.Contains(c,"\"direct\""){t.Fatal("unexpected VM-only route")}
 if _,e=p.Gateway("","",22);e==nil{t.Fatal("bad gateway accepted")}
}

func TestHostLockedWGAndAWG(t *testing.T){
 for _,proto:=range []string{"WireGuard","AmneziaWG"}{
 key:="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
 raw:="[Interface]\nPrivateKey = "+key+"\nAddress = 10.1.0.2/32, fd00::2/128\n"
 if proto=="AmneziaWG"{raw+="Jc = 4\nS4 = 5\n"}
 raw+="[Peer]\nPublicKey = "+key+"\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = example.test:443\n"
 p,e:=Compile(id,proto,raw,netip.MustParseAddr("192.0.2.1"),netip.MustParseAddr("1.1.1.1"))
 if e!=nil{t.Fatal(e)}
 full,e:=p.LockedWindows()
 if e!=nil||full.Target().Engine!="sing-box"||full.tcp||!full.udp||!strings.Contains(full.config,"192.0.2.1/32")||!strings.Contains(full.config,"st-guest")||strings.Contains(full.config,"direct"){t.Fatal(proto,"invalid protected transport",e)}
 if _,e=full.TunnelSource(true);e!=nil{t.Fatal(e)}
 p.config=strings.Replace(p.config,", ::/0","",1)
 if _,e=p.LockedWindows();e==nil{t.Fatal("missing v6 default accepted")}
 }
}
