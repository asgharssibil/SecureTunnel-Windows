//go:build windows && amd64

package guard

import(
 "context"
 "errors"
 "net"
 "net/netip"
 "os"
 "testing"
 "time"
 "securetunnel/windows/internal/lifecycle"
 "securetunnel/windows/internal/network"
)
type testEngine struct{start,verify,stop func()error}
func(e *testEngine)Start(context.Context,lifecycle.Profile,uint64)error{return e.start()}
func(e *testEngine)Verify(context.Context)error{return e.verify()}
func(e *testEngine)Stop(context.Context)error{return e.stop()}
type testFactory struct{new func()(lifecycle.Engine,error)}
func(f testFactory)Validate(context.Context,lifecycle.Profile)error{return nil}
func(f testFactory)New(lifecycle.Profile)(lifecycle.Engine,error){return f.new()}
func listener(t *testing.T)net.Listener{
 t.Helper();l,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)}
 t.Cleanup(func(){l.Close()});go func(){for{c,e:=l.Accept();if e!=nil{return};c.Close()}}();return l
}
func connects(l net.Listener)bool{c,e:=net.DialTimeout("tcp4",l.Addr().String(),time.Second);if e!=nil{return false};c.Close();return true}
func TestNativeScopedGuardLifecycle(t *testing.T){
 dll:=os.Getenv("ST_TEST_WFP_DLL");if dll==""{t.Skip("native WFP DLL not provisioned")}
 ctx:=context.Background()
 scope,e:=os.Executable();if e!=nil{t.Fatal(e)}
 keys,e:=NewKeys();if e!=nil{t.Fatal(e)}
 allowed,other:=listener(t),listener(t)
 if !connects(allowed)||!connects(other){t.Fatal("baseline failed")}
 index,e:=network.BestInterface(netip.MustParseAddr("127.0.0.1"));if e!=nil{t.Fatal(e)}
 loop,e:=Interface(index);if e!=nil{t.Fatal(e)}
 // Loopback is a test stand-in only; do not identify it as a VPN adapter.
 g,e:=NewScoped(dll,os.Getenv("ST_TEST_WFP_SHA256"),scope,keys,
  func(context.Context,lifecycle.Profile)(*Endpoint,error){return nil,nil},
  func(context.Context,lifecycle.Profile)(Identity,error){return loop,nil})
 if e!=nil{t.Fatal(e)}
 defer func(){if e:=g.Release(ctx);e!=nil{t.Error("guard cleanup failed",e)}}()
 f:=testFactory{new:func()(lifecycle.Engine,error){
  return &testEngine{start:func()error{if connects(allowed)||connects(other){return errors.New("traffic passed before commit")};return nil},
   verify:func()error{return nil},stop:func()error{if connects(allowed)||connects(other){return errors.New("traffic passed during stop")};return nil}},nil
 }}
 m,e:=lifecycle.New(g,f,10*time.Second);if e!=nil{t.Fatal(e)}
 p:=lifecycle.Profile{ID:"scope-a",Engine:"test"}
 if e=m.Switch(ctx,p);e!=nil{t.Fatal(e)}
 if !connects(allowed)||!connects(other){t.Fatal("commit did not permit loopback")}
 old:=m.Status().Generation
 p.ID="scope-b";if e=m.Switch(ctx,p);e!=nil{t.Fatal(e)}
 if m.ReportFailure(old){t.Fatal("retired generation changed protection")}
 if !m.ReportFailure(m.Status().Generation)||m.Status().State!=lifecycle.Guarded{t.Fatal("failure not guarded")}
 if connects(allowed)||connects(other){t.Fatal("traffic leaked after engine loss")}
 if e=m.Disconnect(true);e!=nil{t.Fatal(e)}
 if !connects(allowed)||!connects(other){t.Fatal("release did not restore baseline")}
 t.Log("Native WFP-backed lifecycle hold, commit, switch, stale generation, failure and release passed on executable scope")
}
