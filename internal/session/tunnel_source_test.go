package session
import("net/netip";"strings";"testing";"securetunnel/windows/internal/lifecycle")
func TestConfiguredTunnelSource(t *testing.T){
 p,e:=Compile(id,"trojan","trojan://synthetic@example.test:443",netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53"));if e!=nil{t.Fatal(e)}
 for _,v:=range []struct{v4 bool;want string}{{true,"172.29.254.1"},{false,"fd8b:80c8:42d1::1"}}{
  got,e:=p.TunnelSource(v.v4);if e!=nil||got.String()!=v.want{t.Fatal("wrong proxy source",e)}
 }
 for _,engine:=range []string{"WireGuard","AmneziaWG"}{
  w:=Plan{target:lifecycle.Profile{Engine:engine},config:"[Interface]\nAddress = 10.77.0.2/24, fd00::2/64\n[Peer]\nAddress = 192.0.2.88/32\n"}
  ip,e:=w.TunnelSource(true);if e!=nil||ip.String()!="10.77.0.2"{t.Fatal("wrong native IPv4",e)}
  ip,e=w.TunnelSource(false);if e!=nil||ip.String()!="fd00::2"{t.Fatal("wrong native IPv6",e)}
  w.config=strings.Replace(w.config,"10.77.0.2/24","10.77.0.2/24,10.77.0.3/24",1)
  if _,e=w.TunnelSource(true);e==nil{t.Fatal("ambiguous sources accepted")}
 }
 p.config=strings.Replace(p.config,"SecureTunnelProxy","ForeignAdapter",1)
 if _,e=p.TunnelSource(true);e==nil{t.Fatal("foreign adapter accepted")}
}
