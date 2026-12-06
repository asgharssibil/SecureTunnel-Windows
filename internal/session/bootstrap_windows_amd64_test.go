//go:build windows && amd64

package session
import(
 "context";"crypto/tls";"crypto/x509";"encoding/binary";"io";"net";"net/http";"net/http/httptest";"net/netip";"os";"path/filepath";"testing";"time"
 "securetunnel/windows/internal/guard";"securetunnel/windows/internal/lifecycle";"securetunnel/windows/internal/network"
)
func TestNativeScopedDNSBootstrap(t *testing.T){
 dll,sha:=os.Getenv("ST_TEST_WFP_DLL"),os.Getenv("ST_TEST_WFP_SHA256");if dll==""||sha==""{t.Skip("native WFP DLL unavailable")}
 scope,e:=os.Executable();if e!=nil{t.Fatal(e)}
 keys,e:=guard.CreateDualJournal(filepath.Join(t.TempDir(),"wfp-policy-v2.dpapi"),scope);if e!=nil{t.Fatal(e)}
 g,e:=guard.NewDualScoped(dll,sha,scope,keys,func(context.Context,lifecycle.Profile)(*guard.DualEndpoint,error){return nil,nil},func(context.Context,lifecycle.Profile)(guard.Identity,error){return guard.Identity{},nil});if e!=nil{t.Fatal(e)}
 defer func(){if e:=g.Release(context.Background());e!=nil{t.Error(e)}}()
 cert:=httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter,*http.Request){}));defer cert.Close()
 roots:=x509.NewCertPool();roots.AddCert(cert.Certificate())
 server,e:=tls.Listen("tcp4","127.0.0.1:0",&tls.Config{Certificates:cert.TLS.Certificates,MinVersion:tls.VersionTLS12});if e!=nil{t.Fatal(e)}
 defer server.Close()
 other,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer other.Close()
 target:=netip.MustParseAddrPort(server.Addr().String())
 done:=make(chan error,1)
 go func(){
  c,e:=server.Accept();if e!=nil{done<-e;return};defer c.Close()
  _=c.SetDeadline(time.Now().Add(5*time.Second))
  var hdr [2]byte;if _,e=io.ReadFull(c,hdr[:]);e!=nil{done<-e;return}
  q:=make([]byte,int(binary.BigEndian.Uint16(hdr[:])));if _,e=io.ReadFull(c,q);e!=nil{done<-e;return}
  // A DNS response for the exact query, synthetic address, no external traffic.
  if len(q)<12{done<-io.ErrUnexpectedEOF;return}
  b:=append([]byte(nil),q...);binary.BigEndian.PutUint16(b[2:],0x8180);binary.BigEndian.PutUint16(b[6:],1)
  b=append(b,0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,192,0,2,10)
  binary.BigEndian.PutUint16(hdr[:],uint16(len(b)));_,e=c.Write(append(hdr[:],b...));done<-e
 }()
 try:=func(a string)bool{c,e:=net.DialTimeout("tcp4",a,400*time.Millisecond);if e!=nil{return false};c.Close();return true}
 if !try(other.Addr().String()){t.Fatal("baseline failed")}
 t.Logf("WFP scope executable: %s",scope)
 // A distinct listener tests a newly created destination as well as the
 // baseline destination. No success is accepted if either is reachable.
 fresh,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer fresh.Close()
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
 if e=g.Hold(ctx,lifecycle.Profile{});e!=nil{t.Fatal(e)}
 oldReachable,newReachable:=try(other.Addr().String()),try(fresh.Addr().String())
 if oldReachable||newReachable{t.Fatalf("initial scoped hold failed: prior destination=%v fresh destination=%v",oldReachable,newReachable)}
 bootstrap,e:=NewScopedDNSBootstrap(netip.MustParseAddr("192.0.2.53"),g,network.TLSResolver{Server:target,ServerName:"example.com",Source:netip.MustParseAddr("127.0.0.1"),Roots:roots});if e!=nil{t.Fatal(e)}
 ip,dns,e:=bootstrap(ctx,"trojan","trojan://synthetic@vpn.example.test:443");if e!=nil||ip.String()!="192.0.2.10"||dns.String()!="192.0.2.53"{t.Fatal("guarded DNS resolution failed",e)}
 select{case e:=<-done:if e!=nil{t.Fatal(e)};case <-ctx.Done():t.Fatal("DNS fixture timeout")}
 if try(target.String())||try(other.Addr().String())||try(fresh.Addr().String()){t.Fatal("temporary resolver permit retained")}
 if e=g.Release(ctx);e!=nil{t.Fatal(e)}
 if !try(other.Addr().String()){t.Fatal("cleanup failed")}
 t.Log("Scoped WFP hold -> authenticated DNS-over-TLS -> block-only policy -> release verified")
}
