//go:build windows && amd64

package guard

import(
 "context"
 "errors"
 "fmt"
 "io"
 "net"
 "net/netip"
 "os"
 "os/exec"
 "path/filepath"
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
func listener(t *testing.T,network,address string)net.Listener{
 t.Helper();l,e:=net.Listen(network,address);if e!=nil{t.Fatal(e)}
 t.Cleanup(func(){l.Close()});go func(){for{c,e:=l.Accept();if e!=nil{return};go func(c net.Conn){defer c.Close();_ = c.SetDeadline(time.Now().Add(2*time.Second));b:=make([]byte,1);if _,e:=io.ReadFull(c,b);e==nil{_,_=c.Write(b)}}(c)}}();return l
}
func exchange(addr string)bool{
 c,e:=net.DialTimeout("tcp",addr,1500*time.Millisecond);if e!=nil{return false};defer c.Close()
 _=c.SetDeadline(time.Now().Add(1500*time.Millisecond))
 if _,e=c.Write([]byte{0x5a});e!=nil{return false}
 var b [1]byte;_,e=io.ReadFull(c,b[:]);return e==nil&&b[0]==0x5a
}
// A separate process attempts actual TCP application data; its executable
// path is exactly the one installed into the scoped WFP policy.
func TestScopedProbeChild(t *testing.T){
 if os.Getenv("ST_GUARD_PROBE")!="1"{return}
 addr,e:=netip.ParseAddrPort(os.Getenv("ST_GUARD_TARGET"));if e!=nil||!addr.Addr().IsLoopback(){os.Exit(3)}
 if exchange(addr.String()){os.Exit(0)}
 os.Exit(2)
}
func probe(t *testing.T,l net.Listener)bool{
 t.Helper();exe,e:=os.Executable();if e!=nil{t.Fatal(e)}
 ctx,cancel:=context.WithTimeout(context.Background(),8*time.Second);defer cancel()
 c:=exec.CommandContext(ctx,exe,"-test.run=^TestScopedProbeChild$")
 c.Env=append(os.Environ(),"ST_GUARD_PROBE=1","ST_GUARD_TARGET="+l.Addr().String())
 e=c.Run()
 if e==nil{return true}
 var exit *exec.ExitError
 if errors.As(e,&exit)&&exit.ExitCode()==2{return false}
 t.Fatalf("probe process failed unexpectedly: %v",e);return false
}
func verifyTraffic(t *testing.T,want bool,phase string,ls ...net.Listener)error{
 t.Helper()
 for i,l:=range ls{
  // Compare same-process Go dial+payload and independent process, rather
  // than treating a TCP connect return alone as transferred traffic.
  local,child:=exchange(l.Addr().String()),probe(t,l)
  t.Logf("%s target %d: local payload=%v child payload=%v expected=%v",phase,i,local,child,want)
  if local!=want||child!=want{return fmt.Errorf("%s unexpected traffic result (local=%v child=%v)",phase,local,child)}
 }
 return nil
}
func resolvers(t *testing.T)(ResolveEndpoint,ResolveTunnel){
 t.Helper();index,e:=network.BestInterface(netip.MustParseAddr("127.0.0.1"));if e!=nil{t.Fatal(e)}
 loop,e:=Interface(index);if e!=nil{t.Fatal(e)}
 return func(context.Context,lifecycle.Profile)(*Endpoint,error){return nil,nil},func(context.Context,lifecycle.Profile)(Identity,error){return loop,nil}
}
func TestNativeScopedGuardLifecycle(t *testing.T){
 dll:=os.Getenv("ST_TEST_WFP_DLL");if dll==""{t.Skip("native WFP DLL not provisioned")}
 ctx:=context.Background();scope,e:=os.Executable();if e!=nil{t.Fatal(e)}
 keys,e:=NewKeys();if e!=nil{t.Fatal(e)}
 allowed,other:=listener(t,"tcp4","127.0.0.1:0"),listener(t,"tcp4","127.0.0.1:0")
 v6:=listener(t,"tcp6","[::1]:0")
 all:=[]net.Listener{allowed,other,v6}
 if e=verifyTraffic(t,true,"baseline",all...);e!=nil{t.Fatal(e)}
 ep,tun:=resolvers(t)
 g,e:=NewScoped(dll,os.Getenv("ST_TEST_WFP_SHA256"),scope,keys,ep,tun);if e!=nil{t.Fatal(e)}
 defer func(){if e:=g.Release(ctx);e!=nil{t.Error("guard cleanup failed",e)}}()
 f:=testFactory{new:func()(lifecycle.Engine,error){
  return &testEngine{start:func()error{return verifyTraffic(t,false,"start",all...)},
   verify:func()error{return nil},stop:func()error{return verifyTraffic(t,false,"stop",all...)}},nil
 }}
 m,e:=lifecycle.New(g,f,30*time.Second);if e!=nil{t.Fatal(e)}
 p:=lifecycle.Profile{ID:"scope-a",Engine:"test"}
 if e=m.Switch(ctx,p);e!=nil{t.Fatal(e)}
 if e=verifyTraffic(t,true,"commit",all...);e!=nil{t.Fatal(e)}
 old:=m.Status().Generation;p.ID="scope-b";if e=m.Switch(ctx,p);e!=nil{t.Fatal(e)}
 if m.ReportFailure(old){t.Fatal("retired generation changed protection")}
 // Simulate an administrator removing the installed rules independently
 // of the manager. The committed snapshot must detect the missing policy.
 if e=g.Release(ctx);e!=nil{t.Fatal(e)}
 if m.CheckCurrent(m.Status().Generation){t.Fatal("missing WFP policy accepted")}
 if s:=m.Status();s.State!=lifecycle.Guarded||s.ErrorCode!="GUARD_POLICY_LOST"{t.Fatal(s)}
 if e=verifyTraffic(t,false,"policy loss recovery",all...);e!=nil{t.Fatal(e)}
 if e=m.Switch(ctx,p);e!=nil{t.Fatal(e)}
 if !m.ReportFailure(m.Status().Generation)||m.Status().State!=lifecycle.Guarded{t.Fatal("failure not guarded")}
 if e=verifyTraffic(t,false,"failure",all...);e!=nil{t.Fatal(e)}
 if e=m.Disconnect(true);e!=nil{t.Fatal(e)}
 if e=verifyTraffic(t,true,"release",all...);e!=nil{t.Fatal(e)}
 t.Log("Native WFP-backed lifecycle hold, commit, switch, stale generation, failure and release passed on executable scope")
}
// Test recovery across independent process exit. The journal is written
// before policy activation, and the parent can always remove only its
// owned GUIDs. This does not claim reboot/boot-time qualification.
func TestScopedHoldChild(t *testing.T){
 if os.Getenv("ST_GUARD_HOLD")!="1"{return}
 scope,e:=os.Executable();if e!=nil{os.Exit(3)}
 ep,tun:=resolvers(t)
 _,e=RecoverScoped(context.Background(),os.Getenv("ST_TEST_WFP_DLL"),os.Getenv("ST_TEST_WFP_SHA256"),scope,os.Getenv("ST_GUARD_JOURNAL"),ep,tun)
 if e!=nil{t.Log(e);os.Exit(4)}
 os.Exit(0) // intentionally skip cleanup
}
func TestNativeScopedGuardRecovery(t *testing.T){
 dll:=os.Getenv("ST_TEST_WFP_DLL");if dll==""{t.Skip("native WFP DLL not provisioned")}
 ctx:=context.Background();scope,e:=os.Executable();if e!=nil{t.Fatal(e)}
 p:=filepath.Join(t.TempDir(),"wfp-policy.dpapi")
 keys,e:=CreateJournal(p,scope);if e!=nil{t.Fatal(e)}
 if got,e:=ReadJournal(p,scope);e!=nil||got!=keys{t.Fatal("journal roundtrip",e)}
 if _,e=ReadJournal(p,scope+".other");e==nil{t.Fatal("wrong journal scope accepted")}
 if _,e=CreateJournal(p,scope);e==nil{t.Fatal("journal overwrite accepted")}
 ep,tun:=resolvers(t);hash:=os.Getenv("ST_TEST_WFP_SHA256")
 g,e:=NewScoped(dll,hash,scope,keys,ep,tun);if e!=nil{t.Fatal(e)}
 defer func(){if e:=g.Release(ctx);e!=nil{t.Error("recovery cleanup failed",e)}}()
 l:=listener(t,"tcp4","127.0.0.1:0")
 if e=verifyTraffic(t,true,"recovery baseline",l);e!=nil{t.Fatal(e)}
 childCtx,cancel:=context.WithTimeout(ctx,20*time.Second);defer cancel()
 c:=exec.CommandContext(childCtx,scope,"-test.run=^TestScopedHoldChild$","-test.v")
 c.Env=append(os.Environ(),"ST_GUARD_HOLD=1","ST_GUARD_JOURNAL="+p)
 if b,e:=c.CombinedOutput();e!=nil{t.Fatalf("hold process failed: %v %s",e,b)}
 if e=verifyTraffic(t,false,"after policy owner exits",l);e!=nil{t.Fatal(e)}
 recovered,e:=RecoverScoped(ctx,dll,hash,scope,p,ep,tun);if e!=nil{t.Fatal(e)}
 if e=verifyTraffic(t,false,"recovered hold",l);e!=nil{t.Fatal(e)}
 if e=recovered.Release(ctx);e!=nil{t.Fatal(e)}
 if e=verifyTraffic(t,true,"recovered release",l);e!=nil{t.Fatal(e)}
 t.Log("Persistent scoped WFP hold survived process exit; journal-based recovery and release passed")
}
