package session
import("context";"errors";"net/netip";"testing";"securetunnel/windows/internal/control")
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

func TestRegisteredRetryAvoidsDNSAndRejectsMutation(t *testing.T){
 dns:=netip.MustParseAddr("192.0.2.53")
 r:=control.ProvisionRequest{Version:1,ProfileID:id,Protocol:"trojan",Original:"trojan://synthetic@example.test:443"}
 p,e:=Compile(id,r.Protocol,r.Original,netip.MustParseAddr("192.0.2.10"),dns);if e!=nil{t.Fatal(e)}
 calls:=0
 f:=ProvisionRegistered(func(i string)(Plan,error){if i==id{return p,nil};return Plan{},errors.New("missing")},func(context.Context,control.ProvisionRequest)error{calls++;return nil},nil,dns)
 if e=f(context.Background(),r);e!=nil||calls!=0{t.Fatal("exact retry triggered bootstrap",e)}
 changed:=r;changed.Original="trojan://changed@example.test:443"
 if e=f(context.Background(),changed);e==nil||calls!=0{t.Fatal("changed candidate admitted")}
 changed=r;changed.ProfileID="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
 if e=f(context.Background(),changed);e!=nil||calls!=1{t.Fatal("new candidate not provisioned",e)}
}
