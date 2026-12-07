package session
import("fmt";"net/netip";"strings";"testing")
const id="0123456789abcdef0123456789abcdef"
func TestCompilePlan(t *testing.T){
 ip,dns:=netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53")
 for _,v:=range []struct{protocol,raw string;tcp,udp bool}{
 {"trojan","trojan://synthetic-secret@example.test:443",true,false},
 {"ss","ss://aes-256-gcm:synthetic-secret@example.test:443",true,true},
 {"hysteria2","hy2://synthetic-secret@example.test:443",false,true},
 {"tuic","tuic://11111111-2222-4333-8444-555555555555:synthetic-secret@example.test:443",false,true},
 }{
  p,e:=Compile(id,v.protocol,v.raw,ip,dns)
  if e!=nil||p.Target().Engine!="sing-box"||p.Endpoint()!=netip.AddrPortFrom(ip,443){t.Fatal(v.protocol,e)}
  tcp,udp:=p.Transport();if tcp!=v.tcp||udp!=v.udp{t.Fatal("transport mismatch",v.protocol)}
  if strings.Contains(fmt.Sprintf("%v %#v",p,p),"synthetic-secret"){t.Fatal("plan disclosure")}
 }
 if _,e:=Compile(id,"trojan","hy2://synthetic-secret@example.test:443",ip,dns);e==nil{t.Fatal("protocol mismatch accepted")}
 if _,e:=Compile("../bad","trojan","trojan://synthetic-secret@example.test:443",ip,dns);e==nil{t.Fatal("unsafe ID accepted")}
 if _,e:=Compile(id,"sing-box JSON",`{"outbounds":[{"type":"direct"}]}`,ip,dns);e==nil{t.Fatal("arbitrary JSON accepted")}
}
func TestNativePlanPreservesAWG(t *testing.T){
 key:="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
 raw:="[Interface]\nPrivateKey = "+key+"\nAddress = 10.1.0.2/32\nJc = 4\nS4 = 5\n[Peer]\nPublicKey = "+key+"\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = example.test:443\n"
 ip:=netip.MustParseAddr("192.0.2.10")
 p,e:=Compile(id,"AmneziaWG",raw,ip,netip.Addr{})
 if e!=nil||p.target.Engine!="AmneziaWG"||p.config!=strings.Replace(raw,"example.test:443","192.0.2.10:443",1){t.Fatal("native data changed",e)}
 if tcp,udp:=p.Transport();tcp||!udp{t.Fatal("native transport mismatch")}
 if _,e=Compile(id,"WireGuard",raw,ip,netip.Addr{});e==nil{t.Fatal("AWG downgrade accepted")}
}

func TestFullTunnel(t *testing.T) {
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	wg := func(allowed string) string {
		return "[Interface]\nPrivateKey = " + key + "\nAddress = 10.9.0.2/32\n\n[Peer]\nPublicKey = " + key + "\nEndpoint = 198.51.100.7:51820\nAllowedIPs = " + allowed + "\n"
	}
	compile := func(raw string) Plan {
		t.Helper()
		p, e := Compile("0123456789abcdef0123456789abcdef", "WireGuard", raw,
			netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("1.1.1.1"))
		if e != nil {
			t.Fatalf("compile: %v", e)
		}
		return p
	}
	if !compile(wg("0.0.0.0/0, ::/0")).FullTunnel() {
		t.Fatal("full WireGuard tunnel was not recognised")
	}
	if compile(wg("10.0.0.0/8, 192.168.1.0/24")).FullTunnel() {
		t.Fatal("split WireGuard tunnel was reported as full")
	}
	proxy, e := Compile("0123456789abcdef0123456789abcdef", "vless",
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=ws&path=%2Fws",
		netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("1.1.1.1"))
	if e != nil {
		t.Fatalf("compile proxy: %v", e)
	}
	if !proxy.FullTunnel() {
		t.Fatal("auto_route proxy plan was not recognised as a full tunnel")
	}
}
