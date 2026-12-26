package main
import(
 "context"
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
func exitIP(ctx context.Context,proxy *url.URL)string{
 tr:=&http.Transport{DisableKeepAlives:true}
 if proxy==nil&&len(os.Args)==3&&os.Args[1]=="host-exit"{
  name:=map[string]string{"WireGuard":"SecureTunnelWG","AmneziaWG":"SecureTunnelAWG","sing-box":"SecureTunnelProxy"}[os.Args[2]]
  nic,e:=net.InterfaceByName(name);if e!=nil||name==""{return ""}
  values,e:=nic.Addrs();if e!=nil{return ""}
  for _,v:=range values{
   pr,e:=netip.ParsePrefix(v.String());if e!=nil||!pr.Addr().Is4(){continue}
   src:=pr.Addr()
   binding,e:=network.NewInterfaceBinding(uint32(nic.Index),src)
   if e!=nil||binding.Verify(ctx,netip.MustParseAddr("1.1.1.1"))!=nil{return ""}
   d:=net.Dialer{LocalAddr:&net.TCPAddr{IP:net.IP(src.AsSlice())},ControlContext:binding.Control}
   tr.DialContext=d.DialContext;break
  }
  if tr.DialContext==nil{return ""}
 }
 if proxy!=nil{tr.Proxy=http.ProxyURL(proxy)}else if len(os.Args)==2&&os.Args[1]=="guest-exit"{
  data,e:=io.ReadAll(io.LimitReader(os.Stdin,2<<20));if e!=nil{return ""}
  pool:=x509.NewCertPool();if !pool.AppendCertsFromPEM(data){return ""}
  tr.TLSClientConfig=&tls.Config{RootCAs:pool,MinVersion:tls.VersionTLS12}
 }
 defer tr.CloseIdleConnections()
 c:=http.Client{Transport:tr,Timeout:7*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 req,e:=http.NewRequestWithContext(ctx,"GET","https://1.1.1.1/cdn-cgi/trace",nil);if e!=nil{return ""}
 r,e:=c.Do(req);if e!=nil{return ""};defer r.Body.Close()
 if r.StatusCode!=200{return ""}
 b,e:=io.ReadAll(io.LimitReader(r.Body,8192));if e!=nil{return ""}
 for _,v:=range strings.Split(string(b),"\n"){
  if strings.HasPrefix(v,"ip="){a,e:=netip.ParseAddr(strings.TrimSpace(v[3:]));if e==nil&&a.IsGlobalUnicast()&&!a.IsPrivate(){return a.String()}}
 }
 return ""
}
func gateway(id string)int{
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 go func(){var b [1]byte;os.Stdin.Read(b[:]);cancel()}()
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
