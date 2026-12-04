//go:build windows

package control

import(
 "context"
 "encoding/json"
 "fmt"
 "net"
 "os"
 "testing"
 "time"
 "sync/atomic"
 winio "github.com/tailscale/go-winio"
 "golang.org/x/sys/windows"
 "securetunnel/windows/internal/lifecycle"
)
func pipeRequest(t *testing.T,ctx context.Context,name string,req Request)Response{
 t.Helper()
 return pipeRequestLevel(t,ctx,name,req,winio.PipeImpLevelIdentification)
}
func pipeRequestLevel(t *testing.T,ctx context.Context,name string,req Request,level winio.PipeImpLevel)Response{
 t.Helper()
 c,e:=winio.DialPipeAccessImpLevel(ctx,name,windows.GENERIC_READ|windows.GENERIC_WRITE,level);if e!=nil{t.Fatal(e)}
 defer c.Close()
 _=c.SetDeadline(time.Now().Add(2*time.Second))
 if e=json.NewEncoder(c).Encode(req);e!=nil{t.Fatal(e)}
 var v Response;if e=json.NewDecoder(c).Decode(&v);e!=nil{t.Fatal(e)}
 return v
}
func TestAuthenticatedDispatcherPipe(t *testing.T){
 u,e:=windows.GetCurrentProcessToken().GetTokenUser();if e!=nil{t.Fatal(e)}
 sid:=u.User.Sid.String()
 name:=fmt.Sprintf(`\\.\pipe\SecureTunnel.Auth.Test.%d.%d`,os.Getpid(),time.Now().UnixNano())
 l,e:=Listen(name,sid);if e!=nil{t.Fatal(e)}
 ctx,cancel:=context.WithTimeout(context.Background(),8*time.Second);defer cancel()
 b:=&testBackend{started:make(chan struct{}),finish:make(chan struct{})}
 d,e:=NewDispatcher(b,func(id string)(lifecycle.Profile,error){return lifecycle.Profile{ID:id,Engine:"WireGuard"},nil});if e!=nil{t.Fatal(e)}
 defer func(){c,stop:=context.WithTimeout(context.Background(),3*time.Second);defer stop();if e:=d.Close(c);e!=nil{t.Error(e)}}()
 done:=make(chan error,1)
 go func(){done<-ServeCommands(ctx,l,sid,d.Dispatch)}()
 if v:=pipeRequestLevel(t,ctx,name,Request{Version:1,Operation:"status"},winio.PipeImpLevelAnonymous);v.ErrorCode!="ACCESS_DENIED"{t.Fatal("anonymous client accepted",v)}
 if v:=pipeRequest(t,ctx,name,Request{Version:1,Operation:"status"});v.ErrorCode!=""||v.Protection!="Unverified"||v.CanConnect{t.Fatal(v)}
 if v:=pipeRequest(t,ctx,name,Request{Version:1,Operation:"connect",ProfileID:testID});!v.Busy||v.ErrorCode!=""{t.Fatal(v)}
 select{case <-b.started:case <-ctx.Done():t.Fatal("command not started")}
 if v:=pipeRequest(t,ctx,name,Request{Version:1,Operation:"switch",ProfileID:testID});v.ErrorCode!="OPERATION_BUSY"{t.Fatal(v)}
 close(b.finish)
 for{v:=pipeRequest(t,ctx,name,Request{Version:1,Operation:"status"});if !v.Busy{if v.State!="Connected"||v.CanConnect||v.Protection!="Unverified"{t.Fatal(v)};break};select{case <-ctx.Done():t.Fatal("command did not finish");case <-time.After(5*time.Millisecond):}}
 cancel();if e=<-done;e!=nil{t.Fatal(e)}
 t.Log("Authenticated local named pipe reached bounded dispatcher; concurrent switch rejected")
}
func TestPipeTokenRejectsWrongEnrollment(t *testing.T){
 u,e:=windows.GetCurrentProcessToken().GetTokenUser();if e!=nil{t.Fatal(e)}
 sid:=u.User.Sid.String();if sid=="S-1-5-18"{t.Fatal("test requires non-System caller")}
 name:=fmt.Sprintf(`\\.\pipe\SecureTunnel.Auth.Negative.%d.%d`,os.Getpid(),time.Now().UnixNano())
 // Transport permits the current test account, but command authorization
 // intentionally names a different valid SID.
 l,e:=Listen(name,sid);if e!=nil{t.Fatal(e)}
 wrong:="S-1-5-21-1-2-3-4";if wrong==sid{wrong="S-1-5-21-1-2-3-5"}
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 var invoked atomic.Bool
 done:=make(chan error,1)
 go func(){done<-ServeCommands(ctx,l,wrong,func(Request)Response{invoked.Store(true);return DevelopmentStatus()})}()
 v:=pipeRequest(t,ctx,name,Request{Version:1,Operation:"status"})
 if v.ErrorCode!="ACCESS_DENIED"||invoked.Load(){t.Fatal(v)}
 cancel();if e=<-done;e!=nil{t.Fatal(e)}
}
func TestAuthRejectsNonPipe(t *testing.T){
 a,b:=net.Pipe();defer a.Close();defer b.Close()
 if authenticatePipe(a,"S-1-5-18"){t.Fatal("non-pipe authenticated")}
}
