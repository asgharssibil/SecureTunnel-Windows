package network
import("context";"crypto/x509";"errors";"net/http";"net/http/httptest";"net/netip";"strings";"testing")
func TestAuthenticatedPayloadProbe(t *testing.T){
 server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  p:=strings.TrimPrefix(r.URL.Path,"/securetunnel-health/")
  if len(p)!=32{w.WriteHeader(400);return};_,_=w.Write([]byte(p))
 }));defer server.Close()
 target,e:=netip.ParseAddrPort(strings.TrimPrefix(server.URL,"https://"));if e!=nil{t.Fatal(e)}
 roots:=x509.NewCertPool();roots.AddCert(server.Certificate())
 checks:=0
 p:=HTTPSProbe{Server:target,ServerName:"example.com",Source:netip.MustParseAddr("127.0.0.1"),Roots:roots,VerifyRoute:func(context.Context,netip.Addr)error{checks++;return nil}}
 if e=p.Verify(context.Background());e!=nil||checks!=2{t.Fatal("authenticated transfer failed",e,checks)}
 p.ServerName="wrong.example";if e=p.Verify(context.Background());e==nil{t.Fatal("invalid TLS identity accepted")}
 p.ServerName="example.com";p.VerifyRoute=func(context.Context,netip.Addr)error{return errors.New("route changed")};if e=p.Verify(context.Background());e==nil{t.Fatal("invalid route accepted")}
}
func TestProbeRejectsWrongPayloadAndRedirect(t *testing.T){
 for _,redirect:=range []bool{false,true}{
  server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   if redirect{http.Redirect(w,r,"https://example.invalid/",http.StatusFound);return};_,_=w.Write([]byte("not-the-nonce"))
  }))
  target,e:=netip.ParseAddrPort(strings.TrimPrefix(server.URL,"https://"));if e!=nil{server.Close();t.Fatal(e)}
  roots:=x509.NewCertPool();roots.AddCert(server.Certificate())
  p:=HTTPSProbe{Server:target,ServerName:"example.com",Source:netip.MustParseAddr("127.0.0.1"),Roots:roots,VerifyRoute:func(context.Context,netip.Addr)error{return nil}}
  e=p.Verify(context.Background());server.Close();if e==nil{t.Fatal("unverified payload accepted")}
 }
}
