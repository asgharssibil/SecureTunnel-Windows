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

// Fixed identifiers only. The address travels over the private control pipe,
// separately from the diagnostic fields, and never goes to stderr.
type exitResult struct {
	ip, route, https, dns string
}

func (r exitResult) code() string {
	if r.route != "ok" && r.route != "proxy" {
		return r.route
	}
	if r.https != "ok" {
		return r.https
	}
	if r.dns != "ok" && r.dns != "skip" {
		return "dns"
	}
	return "ok"
}

func exitIP(ctx context.Context, proxy *url.URL) string {
	r := inspectExit(ctx,proxy)
	if len(os.Args)==2 && os.Args[1]=="guest-exit" {
		// The parent drains this channel concurrently with stdout.
		fmt.Fprint(os.Stderr,r.route," ",r.https," ",r.dns)
	} else if len(os.Args)==3 && os.Args[1]=="host-exit" && r.ip=="" {
		fmt.Fprint(os.Stderr,r.code())
	}
	return r.ip
}

const traceLimit = 7*time.Second

func inspectExit(parent context.Context, proxy *url.URL) exitResult {
	ctx, cancel := context.WithTimeout(parent,traceLimit)
	defer cancel()
	r:=exitResult{route:"adapter",https:"skip",dns:"skip"}
	// Use the shipped, independently tested roots for this fixed destination
	// on *both* sides. Never wait for a Windows root download over the
	// underlay, or replace this pool with the current host's root store.
	pool:=x509.NewCertPool()
	if !pool.AppendCertsFromPEM(traceRoots){ r.route="roots"; return r }
	tr:=&http.Transport{DisableKeepAlives:true,TLSClientConfig:&tls.Config{RootCAs:pool,MinVersion:tls.VersionTLS12}}
	defer tr.CloseIdleConnections()
	var recheck func()bool
	var dnsDial func(context.Context)(net.Conn,error)
	if proxy!=nil {
		tr.Proxy=http.ProxyURL(proxy)
		r.route="proxy"
	} else {
		name:="STGuest"
		if len(os.Args)==3&&os.Args[1]=="host-exit" {
			name=map[string]string{"WireGuard":"SecureTunnelWG","AmneziaWG":"SecureTunnelAWG","sing-box":"SecureTunnelProxy"}[os.Args[2]]
		} else if len(os.Args)!=2||os.Args[1]!="guest-exit" {r.route="mode";return r}
		nic,e:=net.InterfaceByName(name)
		if e!=nil||name==""{return r}
		values,e:=nic.Addrs()
		if e!=nil{return r}
		r.route="route"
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
			}
			break
		}
		if tr.DialContext==nil{return r}
		r.route="ok"
	}
	return verifySignals(ctx,r,func()(string,string){return readTrace(ctx,tr)},dnsDial,recheck)
}

// Report both signals even when only one succeeds. No alternative interface,
// resolver or HTTP client is consulted after a failed check.
func verifySignals(ctx context.Context,r exitResult, trace func()(string,string),dnsDial func(context.Context)(net.Conn,error),recheck func()bool) exitResult{
	var dnsOK chan bool
	if dnsDial!=nil{
		dnsOK=make(chan bool,1)
		go func(){dnsOK<-checkDNS(ctx,dnsDial)}()
	}
	ip,status:=trace()
	r.https=status
	if dnsOK!=nil{
		select{
		case ok:=<-dnsOK:
			r.dns="failed"
			if ok{r.dns="ok"}else if ctx.Err()!=nil{r.dns="timeout"}
		case <-ctx.Done(): r.dns="timeout"
		}
	}
	if ctx.Err()!=nil {
		if r.https=="ok" && (r.dns=="skip"||r.dns=="ok"){r.https="timeout"}
		return r
	}
	if recheck!=nil&&!recheck(){r.route="route";return r}
	if r.code()=="ok"{r.ip=ip}
	return r
}

func readTrace(ctx context.Context,tr http.RoundTripper)(string,string){
	c:=http.Client{Transport:tr,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
	req,e:=http.NewRequestWithContext(ctx,"GET","https://1.1.1.1/cdn-cgi/trace",nil)
	if e!=nil{return "","transport"}
	r,e:=traceRequest(ctx,&c,req)
	if e!=nil{
		var cert *tls.CertificateVerificationError
		if errors.As(e,&cert){return "","certificate"}
		if os.IsTimeout(e)||ctx.Err()!=nil{return "","timeout"}
		return "","transport"
	}
	defer r.Body.Close()
	if r.StatusCode!=200{return "","http"}
	b,e:=io.ReadAll(io.LimitReader(r.Body,8193))
	if e!=nil||len(b)>8192{return "","body"}
	for _,v:=range strings.Split(string(b),"\n"){
		if strings.HasPrefix(v,"ip="){
			a,e:=netip.ParseAddr(strings.TrimSpace(v[3:]))
			if e==nil&&publicV4(a){return a.String(),"ok"}
		}
	}
	return "","body"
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
 startup,finishStartup:=context.WithTimeout(ctx,gatewayStartupLimit);defer finishStartup()
 v,e:=vault.New(filepath.Join(os.Getenv("LOCALAPPDATA"),"SecureTunnelWindows"));if e!=nil{return 11}
 protocol,raw,e:=v.Selected(startup,id);if e!=nil{return 12}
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
 a,dns,e:=boot(startup,protocol,raw);if e!=nil{return 14}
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
 if e!=nil||fence.Hold(startup,p.Target())!=nil||fence.VerifyRelay(startup,p.Target())!=nil{return 27}
 // Revoke the exception on normal shutdown. Retain the block on the
 // relay binary even while idle. Hyper-V ACLs are independent.
 defer fence.Hold(context.Background(),lifecycle.Profile{})
 private,e:=net.InterfaceByName("vEthernet (AgentLAN)");if e!=nil{return 29}
 lan,e:=guard.Interface(uint32(private.Index));if e!=nil{return 29}
 lease,e:=guard.LeaseRelay(startup,root,relayWFPSHA,outer,&lan,port);if e!=nil{return 30}
 defer lease()
 done,stop,e:=engine.StartVMGateway(ctx,filepath.Join(root,"SecureTunnel.Relay.exe"),gatewaySHA,cfg);if e!=nil{return 20};defer stop()
 // Setup and all retries share one absolute startup deadline. The running
 // engine is owned by ctx, not by the startup timer.
 proxy:=&url.URL{Scheme:"socks5",Host:fmt.Sprintf("127.0.0.1:%d",port),User:url.UserPassword("probe",probe)}
 ip,code:=awaitGateway(startup,done,500*time.Millisecond,func(c context.Context)exitResult{
  return inspectExit(c,proxy)
 })
 if code!=0{return code}
 if startup.Err()!=nil{return 25}
 if fence.VerifyRelay(startup,p.Target())!=nil{return 28}
 if startup.Err()!=nil{return 25}
 finishStartup()
 // Only a private inherited pipe receives this short-lived guest key.
 if _,e=fmt.Fprintln(os.Stdout,secret+" "+ip);e!=nil{return 22}
 for{
  select{case <-ctx.Done():return 0;case <-done:return 23;case <-time.After(15*time.Second):}
  if fence.VerifyRelay(ctx,p.Target())!=nil||exitIP(ctx,proxy)!=ip{return 24}
 }
}
