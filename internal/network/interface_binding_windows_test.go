//go:build windows

package network
import("context";"math/bits";"syscall";"golang.org/x/sys/windows";"crypto/x509";"net";"net/http";"net/http/httptest";"net/netip";"strings";"testing";"time")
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
  // Measure the native readback on a separate, unconnected synthetic socket.
  af,level,value:=windows.AF_INET,0,int(bits.ReverseBytes32(index))
  if family=="tcp6"{af,level,value=windows.AF_INET6,41,int(index)}
  h,e:=windows.Socket(af,windows.SOCK_STREAM,windows.IPPROTO_TCP);if e!=nil{t.Fatal("diagnostic socket",e)}
  defer windows.Closesocket(h)
  if e=windows.SetsockoptInt(h,level,31,value);e!=nil{t.Fatal("diagnostic setsockopt",e)}
  got,e:=windows.GetsockoptInt(h,level,31);if e!=nil{t.Fatal("diagnostic getsockopt",e)}
  t.Logf("synthetic socket readback: matches input=%v matches host index=%v",uint32(got)==uint32(value),uint32(got)==index)
  if uint32(got)!=index{t.Fatal("native host-order interface index mismatch")}
  // Resetting the interface must never be treated as a successful binding.
  if e=windows.SetsockoptInt(h,level,31,0);e!=nil{t.Fatal("diagnostic reset",e)}
  reset,e:=windows.GetsockoptInt(h,level,31);if e!=nil||uint32(reset)!=0{t.Fatal("unexpected reset readback",e)}
  roots:=x509.NewCertPool();roots.AddCert(srv.Certificate())
  p:=HTTPSProbe{Server:target,ServerName:"example.com",Source:source,Roots:roots,VerifyRoute:binding.Verify,SocketControl:func(c context.Context,n,a string,r syscall.RawConn)error{e:=binding.Control(c,n,a,r);if e!=nil{t.Log("binding stage:",e)}else{t.Log("binding control passed")};return e}}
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

func TestInterfaceBindingRejectsNonUnicastTargets(t *testing.T) {
 ctx := context.Background()
 for _, source := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()} {
  index, err := BestInterface(source)
  if err != nil { t.Fatal(err) }
  binding, err := NewInterfaceBinding(index, source)
  if err != nil { t.Fatal(err) }
  for _, raw := range []string{"0.0.0.0", "::", "224.0.0.1", "ff02::1", "::ffff:127.0.0.1", "::1%1"} {
   if err := binding.Verify(ctx, netip.MustParseAddr(raw)); err == nil {
    t.Errorf("invalid target accepted: %s", raw)
   }
  }
 }
}
