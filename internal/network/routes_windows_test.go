//go:build windows

package network
import("context";"net/netip";"testing")
func TestLoopbackRoute(t *testing.T){
 a:=netip.MustParseAddr("127.0.0.1")
 idx,e:=BestInterface(a);if e!=nil||idx==0{t.Fatal("Windows loopback route query failed",e)}
 if e=VerifyRoutes(context.Background(),[]Expectation{{a,idx}});e!=nil{t.Fatal(e)}
 if e=VerifyRoutes(context.Background(),[]Expectation{{a,0}});e==nil{t.Fatal("accepted missing interface")}
}
func TestInvalidRoute(t *testing.T){for _,s:=range []string{"0.0.0.0","::","224.0.0.1","::ffff:127.0.0.1"}{if _,e:=BestInterface(netip.MustParseAddr(s));e==nil{t.Fatal("accepted invalid target")}}}
