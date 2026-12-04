package engine

import(
 "context"
 "encoding/json"
 "fmt"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "net/url"
 "os"
 "os/exec"
 "strings"
 "testing"
 "time"
 "securetunnel/windows/internal/lifecycle"
)
func reservePort(t *testing.T)net.Listener{
 t.Helper();l,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)}
 t.Cleanup(func(){_ = l.Close()});return l
}
func waitPort(ctx context.Context,port int)error{
 addr:=fmt.Sprintf("127.0.0.1:%d",port)
 t:=time.NewTicker(100*time.Millisecond);defer t.Stop()
 for{
  c,e:=(&net.Dialer{Timeout:300*time.Millisecond}).DialContext(ctx,"tcp4",addr);if e==nil{c.Close();return nil}
  select{case <-ctx.Done():return ctx.Err();case <-t.C:}
 }
}
// Diagnostic uses synthetic CI configuration only; production output remains discarded.
func diagnoseSyntheticStartup(t *testing.T,path,config string){
 t.Helper()
 ctx,cancel:=context.WithTimeout(context.Background(),2*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,path,"run","-c","stdin")
 cmd.Stdin=strings.NewReader(strings.Replace(config,`"disabled":true`,`"level":"error"`,1))
 out,e:=cmd.CombinedOutput()
 if len(out)>4096{out=out[:4096]}
 t.Logf("synthetic startup diagnostic: %v: %s",e,out)
}
func TestUpstreamEncryptedTraffic(t *testing.T){
 path:=os.Getenv("ST_TEST_SING_BOX");if path==""{t.Skip("pinned upstream binary not supplied")}
 digest:=os.Getenv("ST_TEST_SING_BOX_SHA256")
 ctx,cancel:=context.WithTimeout(context.Background(),35*time.Second);defer cancel()
 payload:="securetunnel synthetic encrypted data path"
 httpServer:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){_,_=io.WriteString(w,payload)}));defer httpServer.Close()
 // Hold both port reservations simultaneously until each engine starts.
 serverReservation:=reservePort(t);clientReservation:=reservePort(t)
 serverPort:=serverReservation.Addr().(*net.TCPAddr).Port
 clientPort:=clientReservation.Addr().(*net.TCPAddr).Port
 password:="synthetic CI credential only"
 serverJSON:=fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[{"type":"shadowsocks","tag":"ss-in","listen":"127.0.0.1","listen_port":%d,"method":"aes-256-gcm","password":%q}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`,serverPort,password)
 clientJSON:=fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[{"type":"mixed","tag":"test-in","listen":"127.0.0.1","listen_port":%d}],"outbounds":[{"type":"shadowsocks","tag":"proxy","server":"127.0.0.1","server_port":%d,"method":"aes-256-gcm","password":%q}],"route":{"final":"proxy"}}`,clientPort,serverPort,password)
 if !json.Valid([]byte(serverJSON))||!json.Valid([]byte(clientJSON)){t.Fatal("invalid test configuration")}
 failures:=make(chan uint64,4)
 fail:=func(g uint64){select{case failures<-g:default:}}
 server,e:=NewSingBox(path,digest,serverJSON,func(c context.Context,_ uint64)error{return waitPort(c,serverPort)},fail);if e!=nil{t.Fatal(e)}
 defer func(){c,stop:=context.WithTimeout(context.Background(),5*time.Second);defer stop();if e:=server.Stop(c);e!=nil{t.Error(e)}}()
 _ = serverReservation.Close()
 if e=server.Start(ctx,lifecycle.Profile{ID:"server",Engine:"sing-box"},1);e!=nil{t.Fatal(e)}
 if e=server.Verify(ctx);e!=nil{diagnoseSyntheticStartup(t,path,serverJSON);t.Fatal("server readiness failed",e)}
 proxy,_:=url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d",clientPort))
 transport:=&http.Transport{Proxy:http.ProxyURL(proxy),DisableKeepAlives:true};defer transport.CloseIdleConnections()
 httpClient:=&http.Client{Transport:transport,Timeout:2*time.Second}
 probe:=func(c context.Context,_ uint64)error{
  if e:=waitPort(c,clientPort);e!=nil{return e}
  request,e:=http.NewRequestWithContext(c,http.MethodGet,httpServer.URL,nil);if e!=nil{return e}
  res,e:=httpClient.Do(request);if e!=nil{return e};defer res.Body.Close()
  b,e:=io.ReadAll(io.LimitReader(res.Body,1024));if e!=nil||res.StatusCode!=200||string(b)!=payload{return fmt.Errorf("unexpected tunnel test response")};return nil
 }
 client,e:=NewSingBox(path,digest,clientJSON,probe,fail);if e!=nil{t.Fatal(e)}
 defer func(){c,stop:=context.WithTimeout(context.Background(),5*time.Second);defer stop();if e:=client.Stop(c);e!=nil{t.Error(e)}}()
 _ = clientReservation.Close()
 if e=client.Start(ctx,lifecycle.Profile{ID:"client",Engine:"sing-box"},2);e!=nil{t.Fatal(e)}
 if e=client.Verify(ctx);e!=nil{t.Fatal("encrypted loopback data transfer failed",e)}
 // With the only remote Shadowsocks server stopped, the same probe must fail.
 // There is no direct fallback in the client configuration.
 if e=server.Stop(ctx);e!=nil{t.Fatal(e)}
 if e=client.Verify(ctx);e==nil{t.Fatal("data path falsely verified after peer stop")}
 if e=client.Stop(ctx);e!=nil{t.Fatal(e)}
 select{case g:=<-failures:t.Fatalf("unexpected process failure generation %d",g);default:}
}
