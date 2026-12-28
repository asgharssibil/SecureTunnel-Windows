package main
import(
 "context"
 "errors"
 _ "embed"
 "crypto/tls"
 "crypto/x509"
 "crypto/rand"
 "encoding/hex"
 "fmt"
 "io"
 "net"
 "net/http"
 "net/netip"
 "net/url"
 "os"
 "path/filepath"
 "strings"
 "time"
 "sync/atomic"
 "securetunnel/windows/internal/engine"
 "securetunnel/windows/internal/network"
 "securetunnel/windows/internal/guard"
 "securetunnel/windows/internal/lifecycle"
 "golang.org/x/sys/windows"
 "securetunnel/windows/internal/session"
 "securetunnel/windows/internal/vault"
)
var gatewaySHA,relayWFPSHA string
// Independent public CA bundle for fresh, offline Windows installations.
// Only the fixed trace URL uses this pool. Nothing is installed system-wide.
//go:embed trace-roots.pem
var traceRoots []byte

func exitFailure(stage string)string{
 if len(os.Args)>1&&(os.Args[1]=="host-exit"||os.Args[1]=="guest-exit"){fmt.Fprint(os.Stderr,stage)}
 return ""
}
func exitIP(ctx context.Context,proxy *url.URL)string{
 tr:=&http.Transport{DisableKeepAlives:true}
 var recheck func()bool
 var dnsDial func(context.Context)(net.Conn,error)
 guest:=len(os.Args)==2&&os.Args[1]=="guest-exit"
 if proxy==nil{
  if !guest&&(len(os.Args)!=3||os.Args[1]!="host-exit"){return exitFailure("mode")}
  name:="STGuest"
  if !guest{name=map[string]string{"WireGuard":"SecureTunnelWG","AmneziaWG":"SecureTunnelAWG","sing-box":"SecureTunnelProxy"}[os.Args[2]]}
  nic,e:=net.InterfaceByName(name);if e!=nil||name==""{return exitFailure("adapter")}
  pool:=x509.NewCertPool()
  if !pool.AppendCertsFromPEM(traceRoots){return exitFailure("roots")}
  tr.TLSClientConfig=&tls.Config{RootCAs:pool,MinVersion:tls.VersionTLS12}
  values,e:=nic.Addrs();if e!=nil{return ""}
  for _,v:=range values{
   pr,e:=netip.ParsePrefix(v.String());if e!=nil||!pr.Addr().Is4(){continue}
   src:=pr.Addr()
   binding,e:=network.NewInterfaceBinding(uint32(nic.Index),src)
   if e!=nil{continue}
   recheck=func()bool{return binding.Verify(ctx,netip.MustParseAddr("1.1.1.1"))==nil}
   if !recheck(){continue}
   d:=net.Dialer{LocalAddr:&net.TCPAddr{IP:net.IP(src.AsSlice())},ControlContext:binding.Control}
   dnsDial=func(ctx context.Context)(net.Conn,error){return d.DialContext(ctx,"tcp4","1.1.1.1:53")}
   tr.DialContext=func(ctx context.Context,_,address string)(net.Conn,error){
    if address!="1.1.1.1:443"{return nil,errors.New("unexpected trace address")}
    return d.DialContext(ctx,"tcp4",address)
   };break
  }
  if tr.DialContext==nil{return exitFailure("route")}
 }
 if proxy!=nil{tr.Proxy=http.ProxyURL(proxy)}else if len(os.Args)==2&&os.Args[1]=="guest-exit"{
  data,e:=io.ReadAll(io.LimitReader(os.Stdin,2<<20));if e!=nil{return ""}
  pool:=x509.NewCertPool();if !pool.AppendCertsFromPEM(data){return ""}
  tr.TLSClientConfig=&tls.Config{RootCAs:pool,MinVersion:tls.VersionTLS12}
 }
 defer tr.CloseIdleConnections()
 // One deadline for both signals. Probe DNS concurrently so a cold
 // resolver cannot silently extend the existing gateway health deadline.
 ctx,cancel:=context.WithTimeout(ctx,7*time.Second);defer cancel()
 var dnsOK chan bool
 if dnsDial!=nil{
  dnsOK=make(chan bool,1)
  go func(){dnsOK<-checkDNS(ctx,dnsDial)}()
 }
 c:=http.Client{Transport:tr,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 req,e:=http.NewRequestWithContext(ctx,"GET","https://1.1.1.1/cdn-cgi/trace",nil);if e!=nil{return ""}
 r,e:=traceRequest(ctx,&c,req);if e!=nil{
  var cert *tls.CertificateVerificationError
  if errors.As(e,&cert){return exitFailure("certificate")}
  if os.IsTimeout(e){return exitFailure("timeout")}
  return exitFailure("transport")
 };defer r.Body.Close()
 if r.StatusCode!=200{return exitFailure("http")}
 b,e:=io.ReadAll(io.LimitReader(r.Body,8193));if e!=nil||len(b)>8192{return exitFailure("body")}
 if dnsOK!=nil{
  select{case ok:=<-dnsOK:if !ok{return exitFailure("dns")}
  case <-ctx.Done():return exitFailure("dns")}
 }
 if recheck!=nil&&!recheck(){return exitFailure("route")}
 for _,v:=range strings.Split(string(b),"\n"){
  if strings.HasPrefix(v,"ip="){a,e:=netip.ParseAddr(strings.TrimSpace(v[3:]));if e==nil&&publicV4(a){return a.String()}}
 }
 return ""
}
func publicV4(ip netip.Addr)bool{
 if !ip.Is4()||!ip.IsGlobalUnicast()||ip.IsPrivate(){return false}
 for _,prefix:=range []string{"0.0.0.0/8","100.64.0.0/10","192.0.2.0/24","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","240.0.0.0/4"}{
  if netip.MustParsePrefix(prefix).Contains(ip){return false}
 }
 return true
}

// No system resolver fallback. Even if a platform returns an answer from
// cache, a successful connection over the bound socket is required.
func checkDNS(ctx context.Context,dial func(context.Context)(net.Conn,error))bool{
 var connected atomic.Bool
 resolver:=net.Resolver{PreferGo:true,StrictErrors:true,Dial:func(c context.Context,_,_ string)(net.Conn,error){
  conn,e:=dial(c)
  if e==nil{connected.Store(true)}
  return conn,e
 }}
 for attempt:=0;attempt<2;attempt++{
  child,cancel:=context.WithTimeout(ctx,2800*time.Millisecond)
  addrs,e:=resolver.LookupNetIP(child,"ip4","example.com.")
  cancel()
  if e==nil&&connected.Load(){
   for _,ip:=range addrs{if ip.Unmap().Is4()&&ip.Unmap().IsGlobalUnicast()&&!ip.Unmap().IsPrivate(){return true}}
  }
  if ctx.Err()!=nil{return false}
 }
 return false
}

// Retry only temporary errors, once, on exactly the same transport.
// Neither a changed address nor a certificate or route failure is retried.
func traceRequest(ctx context.Context,c *http.Client,req *http.Request)(*http.Response,error){
 child,cancel:=context.WithTimeout(ctx,4200*time.Millisecond)
 // Response body reads still need the request context. Release on close.
 r,e:=c.Do(req.Clone(child))
 var cert *tls.CertificateVerificationError
 retry:=e!=nil&&!errors.As(e,&cert)&&(os.IsTimeout(e)||errors.Is(e,io.EOF)||errors.Is(e,io.ErrUnexpectedEOF))
 if e==nil{retry=r.StatusCode==502||r.StatusCode==503||r.StatusCode==504}
 if !retry||ctx.Err()!=nil{
  if e!=nil{cancel()}else{r.Body=&cancelBody{r.Body,cancel}}
  return r,e
 }
 if r!=nil{r.Body.Close()}
 cancel()
 select{case <-ctx.Done():return nil,ctx.Err();case <-time.After(200*time.Millisecond):}
 return c.Do(req.Clone(ctx))
}
type cancelBody struct{io.ReadCloser;cancel context.CancelFunc}
func(b *cancelBody)Close()error{defer b.cancel();return b.ReadCloser.Close()}

func gateway(id string)int{
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 go func(){_,_=io.Copy(io.Discard,os.Stdin);cancel()}()
 v,e:=vault.New(filepath.Join(os.Getenv("LOCALAPPDATA"),"SecureTunnelWindows"));if e!=nil{return 11}
 protocol,raw,e:=v.Selected(ctx,id);if e!=nil{return 12}
 exe,e:=os.Executable();if e!=nil{return 19}
 root:=filepath.Dir(exe)
 lookup:=func(c context.Context,host string)([]netip.Addr,error){
  resolver:=netip.MustParseAddrPort("1.1.1.1:443")
  index,err:=network.BestInterface(resolver.Addr());if err!=nil{return nil,err}
  device,err:=guard.Interface(index);if err!=nil{return nil,err}
  lease,err:=guard.LeaseRelay(c,root,relayWFPSHA,guard.DualEndpoint{Address:resolver,Physical:device,Transports:guard.TransportTCP},nil,0)
  if err!=nil{return nil,err};defer lease()
  return session.SecureLookup(c,host)
 }
 boot,e:=session.NewEndpointBootstrap(netip.MustParseAddr("1.1.1.1"),lookup);if e!=nil{return 13}
 a,dns,e:=boot(ctx,protocol,raw);if e!=nil{return 14}
 p,e:=session.Compile(id,protocol,raw,a,dns);if e!=nil{return 15}
 seed:=make([]byte,64);if _,e=rand.Read(seed);e!=nil{return 16}
 secret,probe:=hex.EncodeToString(seed[:32]),hex.EncodeToString(seed[32:])
 l,e:=net.ListenTCP("tcp4",&net.TCPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{return 17}
 port:=l.Addr().(*net.TCPAddr).Port
 cfg,e:=p.Gateway(secret,probe,port);l.Close();if e!=nil{return 18}
 // Serialize relay ownership across GUI instances. A losing process
 // cannot release the active process's allowlist on its way out.
 name,_:=windows.UTF16PtrFromString(`Global\SecureTunnel-GuestRelay-v1`)
 mutex,err:=windows.CreateMutex(nil,false,name)
 if mutex!=0{defer windows.CloseHandle(mutex)}
 if err!=nil{return 26}
 var outer guard.DualEndpoint
 fence,e:=guard.OpenRelay(root,relayWFPSHA,func(c context.Context,t lifecycle.Profile)(*guard.DualEndpoint,error){
  if c.Err()!=nil||t!=p.Target(){return nil,context.Canceled}
  index,err:=network.BestInterface(p.Endpoint().Addr());if err!=nil{return nil,err}
  device,err:=guard.Interface(index);if err!=nil{return nil,err}
  tcp,udp:=p.Transport()
  var mask uint32
  if tcp{mask|=guard.TransportTCP};if udp{mask|=guard.TransportUDP}
  outer=guard.DualEndpoint{Address:p.Endpoint(),Physical:device,Transports:mask}
  return &outer,nil
 })
 if e!=nil||fence.Hold(ctx,p.Target())!=nil||fence.VerifyRelay(ctx,p.Target())!=nil{return 27}
 // Revoke the exception on normal shutdown. Retain the block on the
 // relay binary even while idle. Hyper-V ACLs are independent.
 defer fence.Hold(context.Background(),lifecycle.Profile{})
 private,e:=net.InterfaceByName("vEthernet (AgentLAN)");if e!=nil{return 29}
 lan,e:=guard.Interface(uint32(private.Index));if e!=nil{return 29}
 lease,e:=guard.LeaseRelay(ctx,root,relayWFPSHA,outer,&lan,port);if e!=nil{return 30}
 defer lease()
 done,stop,e:=engine.StartVMGateway(ctx,filepath.Join(root,"SecureTunnel.Relay.exe"),gatewaySHA,cfg);if e!=nil{return 20};defer stop()
 proxy:=&url.URL{Scheme:"socks5",Host:fmt.Sprintf("127.0.0.1:%d",port),User:url.UserPassword("probe",probe)}
 for i:=0;i<15;i++{
  select{case <-ctx.Done():return 0;case <-done:return 21;case <-time.After(500*time.Millisecond):}
  ip:=exitIP(ctx,proxy);if ip==""{continue}
  select{case <-done:return 21;default:}
  // Only a private inherited pipe receives this short-lived guest key.
  if fence.VerifyRelay(ctx,p.Target())!=nil{return 28}
  if _,e=fmt.Fprintln(os.Stdout,secret+" "+ip);e!=nil{return 22}
  for{
   select{case <-ctx.Done():return 0;case <-done:return 23;case <-time.After(15*time.Second):}
   if fence.VerifyRelay(ctx,p.Target())!=nil||exitIP(ctx,proxy)!=ip{return 24}
  }
 }
 return 25
}
