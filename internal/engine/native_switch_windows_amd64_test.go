//go:build windows && amd64

package engine

import(
 "context"
 "crypto/ecdh"
 "crypto/rand"
 "encoding/base64"
 "errors"
 "fmt"
 "net"
 "net/netip"
 "os"
 "path/filepath"
 "sync"
 "testing"
 "time"
 "securetunnel/windows/internal/lifecycle"
 "securetunnel/windows/internal/network"
 "securetunnel/windows/internal/staging"
)

// This guard is deliberately test-only: it records lifecycle ordering.
// The experiment changes only two benchmark-range /32 routes, never the
// machine default routes or DNS. It does NOT establish real kill-switch
// protection and must never be used by the production service.
type switchTestGuard struct { held bool; active string }
func(g *switchTestGuard)Hold(_ context.Context,_ lifecycle.Profile)error{g.held=true;return nil}
func(g *switchTestGuard)Commit(_ context.Context,p lifecycle.Profile)error{
 if !g.held{return errors.New("test transition not held")};g.active=p.ID;return nil
}
func(g *switchTestGuard)Release(_ context.Context)error{g.held=false;g.active="";return nil}

type switchTestFactory struct {
 mu sync.Mutex
 builders map[string]func()(lifecycle.Engine,error)
}
func(f *switchTestFactory)Validate(_ context.Context,p lifecycle.Profile)error{
 if (p.ID!="awg"||p.Engine!="AmneziaWG")&&(p.ID!="proxy"||p.Engine!="sing-box")&&(p.ID!="wg"||p.Engine!="WireGuard"){return errors.New("unexpected test profile")}
 return nil
}
func(f *switchTestFactory)New(p lifecycle.Profile)(lifecycle.Engine,error){
 f.mu.Lock();defer f.mu.Unlock()
 build:=f.builders[p.ID];if build==nil{return nil,errors.New("test builder unavailable")};return build()
}
func routeReady(ctx context.Context,name string,target netip.Addr)error{
 ticker:=time.NewTicker(150*time.Millisecond);defer ticker.Stop()
 for{
  i,e:=net.InterfaceByName(name)
  if e==nil&&i.Flags&net.FlagUp!=0{
   if e=network.VerifyRoutes(ctx,[]network.Expectation{{Address:target,Interface:uint32(i.Index)}});e==nil{return nil}
  }
  select{case <-ctx.Done():return errors.New("test TUN route not ready");case <-ticker.C:}
 }
}
func waitAdapterGone(ctx context.Context,name string)error{
 ticker:=time.NewTicker(150*time.Millisecond);defer ticker.Stop()
 for{
  i,e:=net.InterfaceByName(name);if e!=nil||i.Flags&net.FlagUp==0{return nil}
  select{case <-ctx.Done():return errors.New("retired test adapter still active");case <-ticker.C:}
 }
}
func TestNativeEngineSwitch(t *testing.T){
 host,dll,sing:=os.Getenv("ST_TEST_AWG_HOST"),os.Getenv("ST_TEST_AWG_DLL"),os.Getenv("ST_TEST_SING_BOX")
 if host==""||dll==""||sing==""{t.Skip("both actual native engines not provisioned")}
 for _,name:=range []string{"SecureTunnelAWG","SecureTunnelSwitchTest","SecureTunnelWG"}{
  if _,e:=net.InterfaceByName(name);e==nil{t.Fatal("reserved adapter already exists")}
 }
 priv,e:=ecdh.X25519().GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 peer,e:=ecdh.X25519().GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 raw:=fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 198.18.0.1/32\nJc = 3\nJmin = 50\nJmax = 100\n[Peer]\nPublicKey = %s\nAllowedIPs = 198.18.0.2/32\nEndpoint = 192.0.2.1:51820\n",base64.StdEncoding.EncodeToString(priv.Bytes()),base64.StdEncoding.EncodeToString(peer.PublicKey().Bytes()))
 stage:=filepath.Join(t.TempDir(),"switch.dpapi")
 if e=staging.Create(stage,[]byte(raw));e!=nil{t.Fatal("encrypted staging failed",e)}
 defer os.Remove(stage)
 wgPath:=os.Getenv("ST_TEST_WG_HOST");var wgStage string
 if wgPath!=""{wgStage=filepath.Join(t.TempDir(),"SecureTunnelWG.conf.dpapi");wgRaw:=fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 198.18.1.1/32\n[Peer]\nPublicKey = %s\nAllowedIPs = 198.18.1.2/32\nEndpoint = 192.0.2.1:51821\n",base64.StdEncoding.EncodeToString(priv.Bytes()),base64.StdEncoding.EncodeToString(peer.PublicKey().Bytes()));if e=staging.Create(wgStage,[]byte(wgRaw));e!=nil{t.Fatal("WG staging failed",e)};defer os.Remove(wgStage)}
 // No public traffic: route only the benchmark /32 into a reject outbound.
 // The TUN probe verifies an actual OS route, not a successful remote tunnel.
 config:=`{"log":{"disabled":true},"inbounds":[{"type":"tun","tag":"tun","interface_name":"SecureTunnelSwitchTest","address":["198.19.0.1/30"],"route_address":["198.19.0.2/32"],"auto_route":true,"strict_route":false,"dns_mode":"disabled","stack":"mixed"}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"inbound":"tun","action":"reject"}],"final":"direct","auto_detect_interface":true}}`
 guard:=&switchTestGuard{}
 factory:=&switchTestFactory{builders:map[string]func()(lifecycle.Engine,error){}}
 var manager *lifecycle.Manager
 manager,e=lifecycle.New(guard,factory,35*time.Second);if e!=nil{t.Fatal(e)}
 // Failure callbacks run off the engine's wait goroutine and are generation-bound.
 fail:=func(g uint64){go manager.ReportFailure(g)}
 awgProbe:=func(c context.Context,_ uint64)error{
  if e:=waitAdapterGone(c,"SecureTunnelSwitchTest");e!=nil{return e}
  if e:=waitAdapterGone(c,"SecureTunnelWG");e!=nil{return e}
  return routeReady(c,"SecureTunnelAWG",netip.MustParseAddr("198.18.0.2"))
 }
 proxyProbe:=func(c context.Context,_ uint64)error{
  if e:=waitAdapterGone(c,"SecureTunnelAWG");e!=nil{return e}
  if e:=waitAdapterGone(c,"SecureTunnelWG");e!=nil{return e}
  return routeReady(c,"SecureTunnelSwitchTest",netip.MustParseAddr("198.19.0.2"))
 }
 hostHash,dllHash:=testDigest(t,host),testDigest(t,dll)
 factory.builders["awg"]=func()(lifecycle.Engine,error){return NewAmneziaWG(host,hostHash,dll,dllHash,stage,awgProbe,fail)}
 factory.builders["proxy"]=func()(lifecycle.Engine,error){return NewSingBox(sing,os.Getenv("ST_TEST_SING_BOX_SHA256"),config,proxyProbe,fail)}
 if wgPath!=""{wgHash:=testDigest(t,wgPath);factory.builders["wg"]=func()(lifecycle.Engine,error){return NewWireGuard(wgPath,wgHash,wgStage,func(c context.Context,_ uint64)error{if e:=waitAdapterGone(c,"SecureTunnelAWG");e!=nil{return e};if e:=waitAdapterGone(c,"SecureTunnelSwitchTest");e!=nil{return e};return routeReady(c,"SecureTunnelWG",netip.MustParseAddr("198.18.1.2"))},fail)}}
 defer func(){if e:=manager.Disconnect(false);e!=nil{t.Error("native switch cleanup failed",e)}}()
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Minute);defer cancel()
 profiles:=[]lifecycle.Profile{{ID:"awg",Engine:"AmneziaWG"},{ID:"proxy",Engine:"sing-box"},{ID:"awg",Engine:"AmneziaWG"},{ID:"proxy",Engine:"sing-box"}}
 if wgPath!=""{profiles=[]lifecycle.Profile{{ID:"awg",Engine:"AmneziaWG"},{ID:"wg",Engine:"WireGuard"},{ID:"proxy",Engine:"sing-box"},{ID:"awg",Engine:"AmneziaWG"},{ID:"proxy",Engine:"sing-box"},{ID:"wg",Engine:"WireGuard"},{ID:"awg",Engine:"AmneziaWG"}}}
 for i,p:=range profiles{
  if e=manager.Switch(ctx,p);e!=nil{t.Fatalf("native transition %d (%s) failed: %v; state=%+v",i,p.Engine,e,manager.Status())}
  s:=manager.Status()
  if s.State!=lifecycle.Connected||s.ActiveID!=p.ID||s.Generation!=uint64(i+1){t.Fatal("incorrect native transition state")}
  if i>0&&manager.ReportFailure(s.Generation-1){t.Fatal("retired native observer accepted")}
  t.Logf("Native scoped route transition %d: %s; generation %d",i+1,p.Engine,s.Generation)
 }
 if e=manager.Disconnect(true);e!=nil{t.Fatal("native disconnect failed",e)}
 for _,name:=range []string{"SecureTunnelAWG","SecureTunnelSwitchTest"}{
  c,stop:=context.WithTimeout(ctx,15*time.Second)
  e=waitAdapterGone(c,name);stop();if e!=nil{t.Fatal(e)}
 }
 t.Log("Native scoped engine route switching and cleanup passed; test-only guard, no remote VPN")
}
