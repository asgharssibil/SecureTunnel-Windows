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
 "securetunnel/windows/internal/engine"
 "securetunnel/windows/internal/network"
 "securetunnel/windows/internal/session"
 "securetunnel/windows/internal/vault"
)
var gatewaySHA string
// Independent public CA bundle for fresh, offline Windows installations.
// Only the fixed trace URL uses this pool. Nothing is installed system-wide.
//go:embed trace-roots.pem
var traceRoots []byte

func exitFailure(stage string)string{
 if len(os.Args)==3&&os.Args[1]=="host-exit"{fmt.Fprint(os.Stderr,stage)}
 return ""
}
func exitIP(ctx context.Context,proxy *url.URL)string{
 tr:=&http.Transport{DisableKeepAlives:true}
 var recheck func()bool
 if proxy==nil&&len(os.Args)==3&&os.Args[1]=="host-exit"{
  name:=map[string]string{"WireGuard":"SecureTunnelWG","AmneziaWG":"SecureTunnelAWG","sing-box":"SecureTunnelProxy"}[os.Args[2]]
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
 c:=http.Client{Transport:tr,Timeout:7*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 req,e:=http.NewRequestWithContext(ctx,"GET","https://1.1.1.1/cdn-cgi/trace",nil);if e!=nil{return ""}
 r,e:=c.Do(req);if e!=nil{
  var cert *tls.CertificateVerificationError
  if errors.As(e,&cert){return exitFailure("certificate")}
  if os.IsTimeout(e){return exitFailure("timeout")}
  return exitFailure("transport")
 };defer r.Body.Close()
 if r.StatusCode!=200{return exitFailure("http")}
 b,e:=io.ReadAll(io.LimitReader(r.Body,8193));if e!=nil||len(b)>8192{return exitFailure("body")}
 if recheck!=nil&&!recheck(){return exitFailure("route")}
 for _,v:=range strings.Split(string(b),"\n"){
  if strings.HasPrefix(v,"ip="){a,e:=netip.ParseAddr(strings.TrimSpace(v[3:]));if e==nil&&a.IsGlobalUnicast()&&!a.IsPrivate(){return a.String()}}
 }
 return ""
}
func gateway(id string)int{
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 go func(){_,_=io.Copy(io.Discard,os.Stdin);cancel()}()
 v,e:=vault.New(filepath.Join(os.Getenv("LOCALAPPDATA"),"SecureTunnelWindows"));if e!=nil{return 11}
 protocol,raw,e:=v.Selected(ctx,id);if e!=nil{return 12}
 boot,e:=session.NewEndpointBootstrap(netip.MustParseAddr("1.1.1.1"),session.SecureLookup);if e!=nil{return 13}
 a,dns,e:=boot(ctx,protocol,raw);if e!=nil{return 14}
 p,e:=session.Compile(id,protocol,raw,a,dns);if e!=nil{return 15}
 seed:=make([]byte,64);if _,e=rand.Read(seed);e!=nil{return 16}
 secret,probe:=hex.EncodeToString(seed[:32]),hex.EncodeToString(seed[32:])
 l,e:=net.ListenTCP("tcp4",&net.TCPAddr{IP:net.IPv4(127,0,0,1)});if e!=nil{return 17}
 port:=l.Addr().(*net.TCPAddr).Port
 cfg,e:=p.Gateway(secret,probe,port);l.Close();if e!=nil{return 18}
 exe,e:=os.Executable();if e!=nil{return 19}
 done,stop,e:=engine.StartVMGateway(ctx,filepath.Join(filepath.Dir(exe),"sing-box.exe"),gatewaySHA,cfg);if e!=nil{return 20};defer stop()
 proxy:=&url.URL{Scheme:"socks5",Host:fmt.Sprintf("127.0.0.1:%d",port),User:url.UserPassword("probe",probe)}
 for i:=0;i<15;i++{
  select{case <-ctx.Done():return 0;case <-done:return 21;case <-time.After(500*time.Millisecond):}
  ip:=exitIP(ctx,proxy);if ip==""{continue}
  select{case <-done:return 21;default:}
  // Only a private inherited pipe receives this short-lived guest key.
  if _,e=fmt.Fprintln(os.Stdout,secret+" "+ip);e!=nil{return 22}
  for{
   select{case <-ctx.Done():return 0;case <-done:return 23;case <-time.After(15*time.Second):}
   if exitIP(ctx,proxy)!=ip{return 24}
  }
 }
 return 25
}
