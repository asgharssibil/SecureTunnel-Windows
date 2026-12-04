//go:build windows && amd64

package session
import(
 "context"
 "crypto/ecdh"
 "crypto/rand"
 "crypto/sha256"
 "encoding/base64"
 "encoding/hex"
 "fmt"
 "net"
 "net/netip"
 "os"
 "testing"
 "time"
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
 keys,e:=guard.NewKeys();if e!=nil{t.Fatal(e)}
 // Scope is ONLY this test executable. Native transport processes are not
 // globally blocked. This proves factory/lifecycle integration, not VPN
 // leak protection or data transfer to a remote peer.
 g,e:=guard.NewScoped(dll,digest(t,dll),scope,keys,func(context.Context,lifecycle.Profile)(*guard.Endpoint,error){return nil,nil},func(_ context.Context,p lifecycle.Profile)(guard.Identity,error){
  n,e:=net.InterfaceByName(names[indexFor(p)]);if e!=nil{return guard.Identity{},e};return guard.Interface(uint32(n.Index))
 });if e!=nil{t.Fatal(e)}
 defer func(){if e:=g.Release(context.Background());e!=nil{t.Error(e)}}()
 root:=t.TempDir();var m *lifecycle.Manager
 f,e:=NewFactory(b,root,[]Plan{awg,wg,proxy},probe,func(gen uint64){go m.ReportFailure(gen)});if e!=nil{t.Fatal(e)}
 m,e=lifecycle.New(g,f,35*time.Second);if e!=nil{t.Fatal(e)}
 defer func(){if e:=m.Disconnect(false);e!=nil{t.Error(e)}}()
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Minute);defer cancel()
 for _,p:=range []Plan{awg,wg,proxy,awg}{
  if e=m.Switch(ctx,p.Target());e!=nil{t.Fatalf("native factory transition %s: %v",p.Target().Engine,e)}
  if !m.CheckCurrent(m.Status().Generation){t.Fatal("native factory route or scoped guard readback failed")}
  t.Logf("Native factory engine %s: route and scoped WFP readback verified",p.Target().Engine)
 }
 if e=m.Disconnect(false);e!=nil{t.Fatal(e)}
 entries,e:=os.ReadDir(root);if e!=nil||len(entries)!=0{t.Fatal("staged profile cleanup incomplete",e)}
 for _,n:=range names{if i,e:=net.InterfaceByName(n);e==nil&&i.Flags&net.FlagUp!=0{t.Fatal("retired adapter still active")}}
}
