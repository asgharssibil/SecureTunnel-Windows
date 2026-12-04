package session
import("context";"net/netip";"testing";"securetunnel/windows/internal/control")
func TestProvisionCompilesBeforeStore(t *testing.T){
 n:=0
 f:=Provision(func(context.Context,string,string)(netip.Addr,netip.Addr,error){return netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53"),nil},func(_ context.Context,p Plan)error{
  n++;if p.Target().ID!=id||p.Endpoint().String()!="192.0.2.10:443"{t.Fatal("wrong plan")};return nil
 })
 p:=control.ProvisionRequest{Version:1,ProfileID:id,Protocol:"trojan",Original:"trojan://synthetic@example.test:443"}
 if e:=f(context.Background(),p);e!=nil||n!=1{t.Fatal(e,n)}
 p.Original="trojan://synthetic@example.test:443?allowInsecure=1"
 if e:=f(context.Background(),p);e==nil||n!=1{t.Fatal("invalid policy stored")}
}
