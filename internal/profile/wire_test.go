package profile
import("fmt";"strings";"testing")
const k="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
func fixture(ep string)string{return "[Interface]\nPrivateKey = "+k+"\nAddress = 10.1.0.2/32\nDNS = 10.1.0.1\nJc = 4\nS4 = 5\nH1 = 1-3\nI5 = <b 0x01>\n[Peer]\nPublicKey = "+k+"\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = "+ep+"\n"}
func TestPreserve(t *testing.T){for _,ep:=range []string{"vpn.example.test:443","192.0.2.1:51820","[2001:db8::1]:51820"}{raw:=fixture(ep);w,e:=ParseWire(raw,false);if e!=nil||w.Engine()!="AmneziaWG"||w.Original()!=raw{t.Fatal("preservation failed")};if strings.Contains(fmt.Sprintf("%#v %v",w,w),k){t.Fatal("secret leak")}}}
func TestReject(t *testing.T){for _,raw:=range []string{fixture("bad host:1"),fixture("host:0"),fixture("2001:db8::1:443"),strings.Replace(fixture("host:443"),"Jc = 4","PostUp = secret command",1),strings.Replace(fixture("host:443"),"Jc = 4","Unknown = secret",1)}{_,e:=ParseWire(raw,false);if e==nil||strings.Contains(e.Error(),"secret"){t.Fatal("unsafe acceptance or disclosure")}}}
func TestForceNative(t *testing.T){raw:=strings.ReplaceAll(fixture("host:443"),"Jc = 4\nS4 = 5\nH1 = 1-3\nI5 = <b 0x01>\n","");w,e:=ParseWire(raw,false);if e!=nil||w.Engine()!="WireGuard"{t.Fatal("wrong engine")};w,e=ParseWire(raw,true);if e!=nil||w.Engine()!="AmneziaWG"{t.Fatal("force lost")}}
