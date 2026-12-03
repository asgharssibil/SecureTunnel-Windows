//go:build windows && amd64

package engine
import("context";"crypto/ecdh";"crypto/rand";"crypto/sha256";"encoding/base64";"fmt";"io";"net";"net/netip";"os";"path/filepath";"testing";"time";"securetunnel/windows/internal/lifecycle";"securetunnel/windows/internal/network";"securetunnel/windows/internal/staging")
func testDigest(t *testing.T,p string)string{
 t.Helper();f,e:=os.Open(p);if e!=nil{t.Fatal(e)};defer f.Close()
 h:=sha256.New();if _,e=io.Copy(h,f);e!=nil{t.Fatal(e)};return fmt.Sprintf("%x",h.Sum(nil))
}
func TestNativeAWGService(t *testing.T){
 host,dll:=os.Getenv("ST_TEST_AWG_HOST"),os.Getenv("ST_TEST_AWG_DLL")
 if host==""||dll==""{t.Skip("native AWG and Wintun not provisioned")}
 // Synthetic non-default route only. No DNS changes, external probe,
 // real provider credentials, or persistent keepalive.
 priv,e:=ecdh.X25519().GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 peer,e:=ecdh.X25519().GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 raw:=fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 198.18.0.1/32\nJc = 3\nJmin = 50\nJmax = 100\n[Peer]\nPublicKey = %s\nAllowedIPs = 198.18.0.2/32\nEndpoint = 192.0.2.1:51820\n",base64.StdEncoding.EncodeToString(priv.Bytes()),base64.StdEncoding.EncodeToString(peer.PublicKey().Bytes()))
 path:=filepath.Join(t.TempDir(),"test.dpapi")
 if e=staging.Create(path,[]byte(raw));e!=nil{t.Fatal("staging failed",e)}
 defer os.Remove(path)
 ctx,cancel:=context.WithTimeout(context.Background(),70*time.Second);defer cancel()
 probe:=func(c context.Context,_ uint64)error{
  tick:=time.NewTicker(200*time.Millisecond);defer tick.Stop()
  for{
   iface,e:=net.InterfaceByName("SecureTunnelAWG")
   if e==nil&&iface.Flags&net.FlagUp!=0{
    if e=network.VerifyRoutes(c,[]network.Expectation{{Address:netip.MustParseAddr("198.18.0.2"),Interface:uint32(iface.Index)}});e==nil{return nil}
   }
   select{case <-c.Done():return fmt.Errorf("native adapter or route not ready");case <-tick.C:}
  }
 }
 w,e:=NewAmneziaWG(host,testDigest(t,host),dll,testDigest(t,dll),path,probe,func(uint64){});if e!=nil{t.Fatal(e)}
 defer func(){c,stop:=context.WithTimeout(context.Background(),40*time.Second);defer stop();if e:=w.Stop(c);e!=nil{t.Error("AWG cleanup failed",e)}}()
 if e=w.Start(ctx,lifecycle.Profile{ID:"synthetic",Engine:"AmneziaWG"},1);e!=nil{t.Fatal("native AWG startup failed",e)}
 if e=w.Verify(ctx);e!=nil{t.Fatal("native AWG route verification failed",e)}
 t.Log("Native AWG SCM service and Wintun route verified; no remote handshake tested")
 c,stop:=context.WithTimeout(context.Background(),40*time.Second);defer stop()
 if e=w.Stop(c);e!=nil{t.Fatal("native AWG stop failed",e)}
 if i,e:=net.InterfaceByName("SecureTunnelAWG");e==nil&&i.Flags&net.FlagUp!=0{t.Fatal("AWG adapter still up after stop")}
}
