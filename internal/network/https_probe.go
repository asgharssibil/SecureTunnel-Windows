package network

import(
 "context"
 "crypto/rand"
 "crypto/subtle"
 "crypto/tls"
 "crypto/x509"
 "encoding/hex"
 "errors"
 "io"
 "net"
 "net/http"
 "net/netip"
 "net/url"
 "strings"
 "syscall"
 "time"
)

// HTTPSProbe is an explicit opt-in authenticated challenge, not a public IP
// lookup. The operator must provision a health server that echoes the nonce
// from the URL path /securetunnel-health/<hex> as its exact response body.
// No DNS lookup, redirects, proxy, cookies, or insecure TLS are permitted.
// VerifyRoute must independently check the intended tunnel interface,
// before and after transfer. A source address is mandatory.
type HTTPSProbe struct{
 Server netip.AddrPort
 ServerName string
 Source netip.Addr
 Roots *x509.CertPool
 VerifyRoute func(context.Context,netip.Addr)error
 SocketControl func(context.Context,string,string,syscall.RawConn)error
}
func(p HTTPSProbe)Verify(ctx context.Context)error{
 bad:=errors.New("authenticated tunnel transfer unverified")
 ip:=p.Server.Addr()
 valid:=func(a netip.Addr)bool{return a.IsValid()&&!a.IsUnspecified()&&!a.IsMulticast()&&!a.Is4In6()&&a.Zone()==""}
 if !valid(ip)||p.Server.Port()==0||!valid(p.Source)||p.Source.Is4()!=ip.Is4()||p.VerifyRoute==nil||p.ServerName==""||len(p.ServerName)>253||strings.ContainsAny(p.ServerName," /\\:\r\n\x00"){return bad}
 ctx,cancel:=context.WithTimeout(ctx,8*time.Second);defer cancel()
 if e:=p.VerifyRoute(ctx,ip);e!=nil{return bad}
 nonce:=make([]byte,16);if _,e:=rand.Read(nonce);e!=nil{return bad}
 challenge:=hex.EncodeToString(nonce)
 dialer:=net.Dialer{Timeout:4*time.Second,LocalAddr:&net.TCPAddr{IP:p.Source.AsSlice()},ControlContext:p.SocketControl}
 target:=p.Server.String()
 port:=strings.TrimPrefix(target[strings.LastIndex(target,":"):],":")
 authority:=net.JoinHostPort(p.ServerName,port)
 tr:=&http.Transport{
  Proxy:nil,
  TLSClientConfig:&tls.Config{ServerName:p.ServerName,RootCAs:p.Roots,MinVersion:tls.VersionTLS12},
  TLSHandshakeTimeout:4*time.Second,
  ResponseHeaderTimeout:4*time.Second,
  MaxResponseHeaderBytes:8192,
  DisableKeepAlives:true,
  DisableCompression:true,
  DialContext:func(c context.Context,network,address string)(net.Conn,error){
   if address!=authority||network!="tcp"{return nil,bad}
   return dialer.DialContext(c,"tcp",target)
  },
 }
 defer tr.CloseIdleConnections()
 client:=http.Client{Transport:tr,Timeout:8*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return bad}}
 u:=url.URL{Scheme:"https",Host:authority,Path:"/securetunnel-health/"+challenge}
 req,e:=http.NewRequestWithContext(ctx,http.MethodGet,u.String(),nil);if e!=nil{return bad}
 req.Header.Set("Cache-Control","no-store")
 req.Header.Set("User-Agent","SecureTunnel-Health/1")
 res,e:=client.Do(req);if e!=nil{return bad};defer res.Body.Close()
 if res.StatusCode!=http.StatusOK{return bad}
 body,e:=io.ReadAll(io.LimitReader(res.Body,65));if e!=nil||subtle.ConstantTimeCompare(body,[]byte(challenge))!=1{return bad}
 if e=p.VerifyRoute(ctx,ip);e!=nil{return bad}
 return nil
}
