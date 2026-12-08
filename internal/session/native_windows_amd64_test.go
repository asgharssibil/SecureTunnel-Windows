//go:build windows && amd64

package session
import(
 "context"
 "crypto/ecdh"
 "crypto/rand"
 "crypto/sha256"
 "encoding/base64"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "net"
 "net/netip"
 "os"
 "testing"
 "time"
 winio "github.com/tailscale/go-winio"
 "golang.org/x/sys/windows"
 "securetunnel/windows/internal/control"
 "securetunnel/windows/internal/engine"
 "securetunnel/windows/internal/guard"
 "securetunnel/windows/internal/lifecycle"
 "securetunnel/windows/internal/network"
)
func digest(t *testing.T,path string)string{
 t.Helper();b,e:=os.ReadFile(path);if e!=nil{t.Fatal(e)};h:=sha256.Sum256(b);return hex.EncodeToString(h[:])
}
func TestNativeSessionFactory(t *testing.T){
 b:=Binaries{AWGHost:os.Getenv("ST_TEST_AWG_HOST"),AWGDLL:os.Getenv("ST_TEST_AWG_DLL"),WireGuard:os.Getenv("ST_TEST_WG_HOST"),SingBox:os.Getenv("ST_TEST_SING_BOX")}
 dll:=os.Getenv("ST_TEST_WFP_DLL")
 if b.AWGHost==""||b.AWGDLL==""||b.WireGuard==""||b.SingBox==""||dll==""{t.Skip("native components not supplied")}
 b.AWGHostSHA=digest(t,b.AWGHost);b.AWGDLLSHA=digest(t,b.AWGDLL);b.WireGuardSHA=digest(t,b.WireGuard);b.SingBoxSHA=digest(t,b.SingBox)
 names:=[]string{"SecureTunnelAWG","SecureTunnelWG","SecureTunnelFactoryTest"}
 for _,n:=range names{if _,e:=net.InterfaceByName(n);e==nil{t.Fatal("reserved interface exists")}}
 key,e:=ecdh.X25519().GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 peer,e:=ecdh.X25519().GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 raw:=func(local,route,extra string)string{return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\n%s[Peer]\nPublicKey = %s\nAllowedIPs = %s\nEndpoint = 192.0.2.1:51820\n",base64.StdEncoding.EncodeToString(key.Bytes()),local,extra,base64.StdEncoding.EncodeToString(peer.PublicKey().Bytes()),route)}
 ep:=netip.MustParseAddr("192.0.2.1")
 awg,e:=Compile("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","AmneziaWG",raw("198.18.0.1/32","198.18.0.2/32","Jc = 3\nJmin = 50\nJmax = 100\n"),ep,netip.Addr{});if e!=nil{t.Fatal(e)}
 wg,e:=Compile("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","WireGuard",raw("198.18.1.1/32","198.18.1.2/32",""),ep,netip.Addr{});if e!=nil{t.Fatal(e)}
 // Only this test constructs a scoped synthetic plan directly: no default
 // route, DNS, external server or arbitrary JSON through the production compiler.
 proxy:=Plan{target:lifecycle.Profile{ID:"cccccccccccccccccccccccccccccccc",Engine:"sing-box"},endpoint:netip.AddrPortFrom(ep,443),tcp:true,config:`{"log":{"disabled":true},"inbounds":[{"type":"tun","tag":"tun","interface_name":"SecureTunnelFactoryTest","address":["198.19.0.1/30"],"route_address":["198.19.0.2/32"],"auto_route":true,"strict_route":false,"dns_mode":"disabled","stack":"mixed"}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"inbound":"tun","action":"reject"}],"final":"direct","auto_detect_interface":true}}`}
 indexFor:=func(p lifecycle.Profile)int{switch p.Engine{case "AmneziaWG":return 0;case "WireGuard":return 1;default:return 2}}
 routes:=[]string{"198.18.0.2","198.18.1.2","198.19.0.2"}
 probe:=func(p Plan)engine.Probe{return func(ctx context.Context,_ uint64)error{
  ix:=indexFor(p.target)
  for{
   n,e:=net.InterfaceByName(names[ix]);ready:=e==nil&&n.Flags&net.FlagUp!=0
   if ready{ready=network.VerifyRoutes(ctx,[]network.Expectation{{Address:netip.MustParseAddr(routes[ix]),Interface:uint32(n.Index)}})==nil}
   for i,name:=range names{if i!=ix{if other,e:=net.InterfaceByName(name);e==nil&&other.Flags&net.FlagUp!=0{ready=false}}}
   if ready{return nil}
   select{case <-ctx.Done():return ctx.Err();case <-time.After(150*time.Millisecond):}
  }
 }}
 scope,e:=os.Executable();if e!=nil{t.Fatal(e)}
 keys,e:=guard.NewDualKeys();if e!=nil{t.Fatal(e)}
 // Scope is ONLY this test executable. Native transport processes are not
 // globally blocked. This proves factory/lifecycle integration, not VPN
 // leak protection or data transfer to a remote peer.
 g,e:=guard.NewDualScoped(dll,digest(t,dll),scope,keys,func(context.Context,lifecycle.Profile)(*guard.DualEndpoint,error){return nil,nil},func(_ context.Context,p lifecycle.Profile)(guard.Identity,error){
  n,e:=net.InterfaceByName(names[indexFor(p)]);if e!=nil{return guard.Identity{},e};return guard.Interface(uint32(n.Index))
 });if e!=nil{t.Fatal(e)}
 defer func(){if e:=g.Release(context.Background());e!=nil{t.Error(e)}}()
 root:=t.TempDir();var m *lifecycle.Manager
 f,e:=NewFactory(b,root,[]Plan{awg,wg,proxy},probe,func(gen uint64){go m.ReportFailure(gen)});if e!=nil{t.Fatal(e)}
 m,e=lifecycle.New(g,f,35*time.Second);if e!=nil{t.Fatal(e)}
 defer func(){if e:=m.Disconnect(false);e!=nil{t.Error(e)}}()
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Minute);defer cancel()
 u,e:=windows.GetCurrentProcessToken().GetTokenUser();if e!=nil{t.Fatal(e)}
 pipe:=fmt.Sprintf("\\\\.\\pipe\\SecureTunnel.NativeSession.Test.%d.%d",os.Getpid(),time.Now().UnixNano())
 listener,e:=control.Listen(pipe,u.User.Sid.String());if e!=nil{t.Fatal(e)}
 hostCtx,stopHost:=context.WithCancel(ctx)
 hostDone:=make(chan error,1)
 go func(){hostDone<-control.RunSessionHost(hostCtx,listener,u.User.Sid.String(),m,f.Lookup,time.Second,2*time.Minute)}()
 defer func(){stopHost();select{case e:=<-hostDone:if e!=nil{t.Error("session host shutdown",e)};case <-time.After(2*time.Minute):t.Error("session host did not shut down")}}()
 request:=func(op,id string)control.Response{
  t.Helper()
  c,e:=winio.DialPipeAccessImpLevel(ctx,pipe,windows.GENERIC_READ|windows.GENERIC_WRITE,winio.PipeImpLevelIdentification);if e!=nil{t.Fatal(e)}
  defer c.Close();_=c.SetDeadline(time.Now().Add(3*time.Second))
  if e=json.NewEncoder(c).Encode(control.Request{Version:1,Operation:op,ProfileID:id});e!=nil{t.Fatal(e)}
  var v control.Response;if e=json.NewDecoder(c).Decode(&v);e!=nil{t.Fatal(e)};return v
 }
 wait:=func(state lifecycle.State,gen uint64){
  t.Helper()
  for{
   v:=request("status","")
   if !v.Busy&&v.Generation>=gen{
    if v.ErrorCode!=""{t.Fatal("native IPC command failed",v.ErrorCode)}
    if v.State!=string(state)||v.CanConnect||v.Protection!="Unverified"{t.Fatal("unexpected scoped IPC status",v)}
    return
   }
   select{case <-ctx.Done():t.Fatal("IPC command timeout");case <-time.After(100*time.Millisecond):}
  }
 }
 if v:=request("connect","dddddddddddddddddddddddddddddddd");v.ErrorCode!="PROFILE_UNAVAILABLE"{t.Fatal("unknown profile accepted",v)}
 for i,p:=range []Plan{awg,wg,proxy,awg}{
  op:="switch";if i==0{op="connect"}
  if v:=request(op,p.Target().ID);!v.Busy||v.ErrorCode!=""{t.Fatal("native IPC command rejected",v)}
  wait(lifecycle.Connected,uint64(i+1))
  if !m.CheckCurrent(m.Status().Generation){t.Fatal("native factory route or scoped guard readback failed")}
  t.Logf("Authenticated IPC native engine %s: route and scoped WFP readback verified",p.Target().Engine)
 }
 // Remove the actual scoped WFP policy outside the lifecycle manager.
 // The host's periodic monitor, not a manual CheckCurrent call, must
 // notice the missing rules and recover the hold before stopping the engine.
 if e=g.Release(ctx);e!=nil{t.Fatal(e)}
 for{
  v:=request("status","")
  if !v.Busy&&v.State==string(lifecycle.Guarded)&&v.Generation>4{
   if v.ErrorCode!="GUARD_POLICY_LOST"{t.Fatal("missing recovery diagnostic",v)}
   break
  }
  select{case <-ctx.Done():t.Fatal("automatic protection recovery timeout");case <-time.After(100*time.Millisecond):}
 }
 if m.Status().ErrorCode!="GUARD_POLICY_LOST"{t.Fatal(m.Status())}
 t.Log("Authenticated IPC host automatically recovered from scoped WFP loss")
 if v:=request("disconnect","");!v.Busy||v.ErrorCode!=""{t.Fatal(v)}
 wait(lifecycle.Guarded,6)
 entries,e:=os.ReadDir(root);if e!=nil||len(entries)!=0{t.Fatal("staged profile cleanup incomplete",e)}
 for _,n:=range names{if i,e:=net.InterfaceByName(n);e==nil&&i.Flags&net.FlagUp!=0{t.Fatal("retired adapter still active")}}
}
