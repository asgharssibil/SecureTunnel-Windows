//go:build windows && amd64

package session
import(
 "context"
 "crypto/ecdh"
 "crypto/rand"
 "encoding/base64"
 "errors"
 "fmt"
 "net"
 "os"
 "path/filepath"
 "testing"
 "time"
 "golang.org/x/sys/windows"
 "golang.org/x/sys/windows/svc"
 "golang.org/x/sys/windows/svc/mgr"
 "securetunnel/windows/internal/engine"
 "securetunnel/windows/internal/staging"
)
func TestNativeOrphanRecovery(t *testing.T){
 b:=Binaries{AWGHost:os.Getenv("ST_TEST_AWG_HOST"),AWGDLL:os.Getenv("ST_TEST_AWG_DLL"),WireGuard:os.Getenv("ST_TEST_WG_HOST")}
 if b.AWGHost==""||b.AWGDLL==""||b.WireGuard==""{t.Skip("native components unavailable")}
 b.AWGHostSHA=digest(t,b.AWGHost);b.AWGDLLSHA=digest(t,b.AWGDLL);b.WireGuardSHA=digest(t,b.WireGuard)
 root:=filepath.Join(t.TempDir(),"protected")
 lease,e:=staging.CreateProtectedRoot(root);if e!=nil{t.Fatal(e)};defer lease.Close()
 m,e:=mgr.Connect();if e!=nil{t.Fatal(e)};defer m.Disconnect()
 priv,e:=ecdh.X25519().GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 peer,e:=ecdh.X25519().GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 for _,v:=range []struct{name,adapter,binary,filename,extra,local,remote string}{
  {"SecureTunnelAWG","SecureTunnelAWG",b.AWGHost,"SecureTunnelAWG.dpapi","Jc = 3\nJmin = 50\nJmax = 100\n","198.18.6.1/32","198.18.6.2/32"},
  {"WireGuardTunnel$SecureTunnelWG","SecureTunnelWG",b.WireGuard,"SecureTunnelWG.conf.dpapi","","198.18.7.1/32","198.18.7.2/32"},
 }{t.Run(v.adapter,func(t *testing.T){
  present,e:=engine.NativeServicePresent(v.name);if e!=nil||present{t.Fatal("reserved service already present",e)}
  dir,e:=os.MkdirTemp(root,"session-");if e!=nil{t.Fatal(e)}
  file:=filepath.Join(dir,v.filename)
  raw:=fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\n%s[Peer]\nPublicKey = %s\nAllowedIPs = %s\nEndpoint = 192.0.2.1:51820\n",base64.StdEncoding.EncodeToString(priv.Bytes()),v.local,v.extra,base64.StdEncoding.EncodeToString(peer.PublicKey().Bytes()),v.remote)
  if e=staging.Create(file,[]byte(raw));e!=nil{t.Fatal(e)}
  args:=[]string{"/tunnelservice",file};display:="SecureTunnel WireGuard"
  if v.adapter=="SecureTunnelAWG"{args=[]string{b.AWGDLL,b.AWGDLLSHA,file};display="SecureTunnel AmneziaWG"}
  cfg:=mgr.Config{DisplayName:display,ServiceType:windows.SERVICE_WIN32_OWN_PROCESS,StartType:mgr.StartManual,ErrorControl:mgr.ErrorNormal,Dependencies:[]string{"Nsi","TcpIp"},SidType:windows.SERVICE_SID_TYPE_UNRESTRICTED}
  // First create an unrelated stopped registration using the same reserved
  // name and path but wrong arguments. It must remain completely untouched.
  wrong:=append(append([]string(nil),args...),"unexpected")
  s,e:=m.CreateService(v.name,v.binary,cfg,wrong...);if e!=nil{t.Fatal(e)}
  ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
  if e=RecoverNativeSessions(ctx,root,b);e==nil{_ = s.Delete();_ = s.Close();t.Fatal("foreign registration recovered")}
  st,e:=s.Query();if e!=nil||st.State!=svc.Stopped{_ = s.Delete();_ = s.Close();t.Fatal("foreign service changed",e)}
  if _,e=os.Stat(file);e!=nil{_ = s.Delete();_ = s.Close();t.Fatal("foreign staging removed",e)}
  if e=s.Delete();e!=nil{_ = s.Close();t.Fatal(e)};_ = s.Close()
  // Create and start the real native service with benchmark /32 only,
  // then close its SCM handle to simulate a lost controller. No default
  // routes, DNS, external VPN or global firewall are involved.
  // SCM deletion is asynchronous. Retry only our own fixture's pending
  // deletion. A conflicting new registration must fail immediately.
  for {
   s,e=m.CreateService(v.name,v.binary,cfg,args...)
   if !errors.Is(e,windows.ERROR_SERVICE_MARKED_FOR_DELETE){break}
   select{case <-ctx.Done():t.Fatal("fixture deletion timed out");case <-time.After(150*time.Millisecond):}
  }
  if e!=nil{t.Fatal(e)}
  // Emergency cleanup owns only this exact registration created above.
  defer func(){q,e:=m.OpenService(v.name);if e==nil{_,_=q.Control(svc.Stop);_=q.Delete();_=q.Close()}}()
  if e=s.Start();e!=nil{_ = s.Close();t.Fatal(e)}
  for{
   st,e=s.Query();if e!=nil||st.State==svc.Stopped{_ = s.Close();t.Fatal("native fixture failed",e)}
   if st.State==svc.Running{break}
   select{case <-ctx.Done():_ = s.Close();t.Fatal("native start timeout");case <-time.After(200*time.Millisecond):}
  }
  if e=s.Close();e!=nil{t.Fatal(e)}
  if e=RecoverNativeSessions(ctx,root,b);e!=nil{t.Fatal("orphan recovery failed",e)}
  present,e=engine.NativeServicePresent(v.name);if e!=nil||present{t.Fatal("orphan registration retained",e)}
  if n,e:=net.InterfaceByName(v.adapter);e==nil&&n.Flags&net.FlagUp!=0{t.Fatal("orphan adapter retained")}
  if _,e=os.Stat(dir);!os.IsNotExist(e){t.Fatal("staging retained",e)}
  if e=RecoverNativeSessions(ctx,root,b);e!=nil{t.Fatal("repeat recovery failed",e)}
  t.Log("Native orphan recovery, foreign registration refusal and repeat cleanup verified",v.adapter)
 })}
}
