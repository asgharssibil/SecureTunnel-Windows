//go:build windows

package network
import("context";"crypto/x509";"net";"net/http";"net/http/httptest";"net/netip";"strings";"testing";"time")
func TestWindowsBoundHTTPSProbe(t *testing.T){
 for _,family:=range []string{"tcp4","tcp6"}{t.Run(family,func(t *testing.T){
  addr:="127.0.0.1:0";source:=netip.MustParseAddr("127.0.0.1")
  if family=="tcp6"{addr="[::1]:0";source=netip.IPv6Loopback()}
  l,e:=net.Listen(family,addr)
  if e!=nil{if family=="tcp6"{t.Skip("IPv6 loopback unavailable")};t.Fatal(e)}
  srv:=httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){_,_=w.Write([]byte(strings.TrimPrefix(r.URL.Path,"/securetunnel-health/")))}))
  srv.Listener.Close();srv.Listener=l;srv.StartTLS();defer srv.Close()
  target,e:=netip.ParseAddrPort(l.Addr().String());if e!=nil{t.Fatal(e)}
  index,e:=BestInterface(target.Addr());if e!=nil{t.Fatal(e)}
  binding,e:=NewInterfaceBinding(index,source);if e!=nil{t.Fatal(e)}
  roots:=x509.NewCertPool();roots.AddCert(srv.Certificate())
  p:=HTTPSProbe{Server:target,ServerName:"example.com",Source:source,Roots:roots,VerifyRoute:binding.Verify,SocketControl:binding.Control}
  ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);defer cancel()
  if e=p.Verify(ctx);e!=nil{t.Fatal("bound authenticated HTTPS failed",e)}
  stale:=binding;stale.luid^=1
  p.VerifyRoute=stale.Verify;p.SocketControl=stale.Control
  if e=p.Verify(ctx);e==nil{t.Fatal("stale interface accepted")}
  p.VerifyRoute=binding.Verify;p.SocketControl=stale.Control
  if e=p.Verify(ctx);e==nil{t.Fatal("socket binding failure fell back")}
  if _,e=NewInterfaceBinding(index,netip.MustParseAddr("192.0.2.123"));e==nil{t.Fatal("nonlocal source accepted")}
  t.Log("Windows socket interface option and authenticated transfer verified",family)
 })}
}
