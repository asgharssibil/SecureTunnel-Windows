package network
import("context";"crypto/tls";"crypto/x509";"encoding/binary";"errors";"io";"net/http";"net/http/httptest";"net/netip";"sync/atomic";"testing";"time")
func dnsFixture(q []byte,typ uint16,address []byte)[]byte{
 b:=append([]byte(nil),q...)
 binary.BigEndian.PutUint16(b[2:],0x8180);binary.BigEndian.PutUint16(b[6:],1)
 b=append(b,0xc0,0x0c,byte(typ>>8),byte(typ),0,1,0,0,0,60,0,byte(len(address)))
 return append(b,address...)
}
func TestTLSResolverWireValidation(t *testing.T){
 q,e:=dnsQuery("vpn.example.test",1);if e!=nil{t.Fatal(e)}
 b:=dnsFixture(q,1,[]byte{192,0,2,10})
 a,e:=dnsAnswers(q,b,"vpn.example.test",1);if e!=nil||len(a)!=1||a[0].String()!="192.0.2.10"{t.Fatal("valid answer rejected",e)}
 for _,mutate:=range []func([]byte){
  func(b []byte){b[0]^=1},func(b []byte){b[2]|=2},func(b []byte){b[12]='x'},func(b []byte){b[len(q)]=0xc0;b[len(q)+1]=byte(len(q))},
 }{
  c:=append([]byte(nil),b...);mutate(c);if _,e=dnsAnswers(q,c,"vpn.example.test",1);e==nil{t.Fatal("malformed response accepted")}
 }
 if _,e=dnsAnswers(q,b[:len(b)-1],"vpn.example.test",1);e==nil{t.Fatal("truncated response accepted")}
}
func TestTLSResolverAuthenticatedLocal(t *testing.T){
 cert:=httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter,*http.Request){}))
 defer cert.Close()
 roots:=x509.NewCertPool();roots.AddCert(cert.Certificate())
 l,e:=tls.Listen("tcp4","127.0.0.1:0",&tls.Config{Certificates:cert.TLS.Certificates,MinVersion:tls.VersionTLS12});if e!=nil{t.Fatal(e)}
 defer l.Close()
 var queries atomic.Int32
 done:=make(chan struct{})
 go func(){defer close(done);for{
  c,e:=l.Accept();if e!=nil{return}
  func(){defer c.Close();_=c.SetDeadline(time.Now().Add(4*time.Second))
   var hdr [2]byte;if _,e=io.ReadFull(c,hdr[:]);e!=nil{return}
   n:=int(binary.BigEndian.Uint16(hdr[:]));if n<12||n>512{return}
   q:=make([]byte,n);if _,e=io.ReadFull(c,q);e!=nil{return}
   host,pos,e:=dnsName(q,12);if e!=nil||host!="vpn.example.test"||pos+4!=len(q){return}
   typ:=binary.BigEndian.Uint16(q[pos:]);if typ!=1{return};queries.Add(1)
   b:=dnsFixture(q,1,[]byte{192,0,2,10});binary.BigEndian.PutUint16(hdr[:],uint16(len(b)))
   _,_=c.Write(append(hdr[:],b...))
  }()
 }}()
 defer func(){l.Close();<-done}()
 target:=netip.MustParseAddrPort(l.Addr().String())
 checks:=0
 r:=TLSResolver{Server:target,ServerName:"example.com",Source:netip.MustParseAddr("127.0.0.1"),Roots:roots,Authorize:func(_ context.Context,a netip.AddrPort)error{checks++;if a!=target{return errors.New("wrong route")};return nil}}
 a,e:=r.Lookup(context.Background(),"vpn.example.test");if e!=nil||len(a)!=1||a[0].String()!="192.0.2.10"||checks!=2||queries.Load()!=1{t.Fatal("TLS resolution failed",e,checks)}
 ctx,cancel:=context.WithCancel(context.Background())
 checks=0
 r.Authorize=func(context.Context,netip.AddrPort)error{checks++;if checks==2{cancel()};return nil}
 if a,e=r.Lookup(ctx,"vpn.example.test");e==nil||len(a)!=0||checks!=2||queries.Load()!=2{t.Fatal("canceled final authorization returned DNS answers",e)}
 cancel()
 ctx,cancel=context.WithCancel(context.Background())
 checks=0
 r.Authorize=func(context.Context,netip.AddrPort)error{checks++;cancel();return nil}
 if a,e=r.Lookup(ctx,"vpn.example.test");e==nil||len(a)!=0||checks!=1||queries.Load()!=2{t.Fatal("canceled initial authorization accepted",e)}
 cancel()
 r.Authorize=func(context.Context,netip.AddrPort)error{return nil}
 r.ServerName="wrong.example";if _,e=r.Lookup(context.Background(),"vpn.example.test");e==nil||queries.Load()!=2{t.Fatal("TLS identity bypass")}
 r.ServerName="example.com";r.Authorize=func(context.Context,netip.AddrPort)error{return errors.New("guard not active")}
 if _,e=r.Lookup(context.Background(),"vpn.example.test");e==nil||queries.Load()!=2{t.Fatal("unguarded DNS query")}
}

func TestDNSRejectsUnrelatedAnswer(t *testing.T){
 q,e:=dnsQuery("vpn.example.test",1);if e!=nil{t.Fatal(e)}
 b:=dnsFixture(q,1,[]byte{192,0,2,10})
 // Point the answer owner to the second label, not the queried name.
 b[len(q)+1]=16
 a,e:=dnsAnswers(q,b,"vpn.example.test",1)
 if e!=nil||len(a)!=0{t.Fatal("unrelated answer accepted",e)}
}
