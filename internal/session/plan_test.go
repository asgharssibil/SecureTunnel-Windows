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
