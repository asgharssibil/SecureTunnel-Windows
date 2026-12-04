package profile
import("net/netip";"strings";"testing")
func TestResolveWireEndpoint(t *testing.T){
 raw:=fixture("vpn.example.test:443")
 ip:=netip.MustParseAddr("2001:db8::1")
 w,ep,e:=ResolveWireEndpoint(raw,true,ip)
 if e!=nil||ep.String()!="[2001:db8::1]:443"||w.Original()!=strings.Replace(raw,"vpn.example.test:443",ep.String(),1)||w.Engine()!="AmneziaWG"{t.Fatal("endpoint binding or field preservation failed",e)}
 if _,_,e=ResolveWireEndpoint(fixture("192.0.2.1:443"),true,ip);e==nil{t.Fatal("literal mismatch accepted")}
}
