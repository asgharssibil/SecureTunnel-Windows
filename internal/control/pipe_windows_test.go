//go:build windows

package control
import("context";"encoding/json";"fmt";"os";"testing";"time";winio "github.com/tailscale/go-winio";"golang.org/x/sys/windows")
func TestLocalPipe(t *testing.T){
 token:=windows.GetCurrentProcessToken();u,e:=token.GetTokenUser();if e!=nil{t.Fatal(e)}
 name:=fmt.Sprintf(`\\.\pipe\SecureTunnel.Test.%d.%d`,os.Getpid(),time.Now().UnixNano())
 l,e:=Listen(name,u.User.Sid.String());if e!=nil{t.Fatal(e)}
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 done:=make(chan error,1);go func(){done<-Serve(ctx,l,DevelopmentStatus)}()
 c,e:=winio.DialPipeContext(ctx,name);if e!=nil{t.Fatal(e)}
 defer c.Close();_ = c.SetDeadline(time.Now().Add(2*time.Second))
 if _,e=c.Write([]byte("{\"version\":1,\"operation\":\"status\"}\n"));e!=nil{t.Fatal(e)}
 var s Response;if e=json.NewDecoder(c).Decode(&s);e!=nil||s.State!="Disconnected"||s.CanConnect{t.Fatal("invalid pipe status",e)}
 cancel();if e=<-done;e!=nil{t.Fatal(e)}
}
func TestPipeSIDValidation(t *testing.T){
 for _,s:=range []string{"S-1-1-0","S-1-5-18","S-1-5-21-1)(A;;GA;;;WD"}{if _,e:=Descriptor(s);e==nil{t.Fatal("unsafe SID accepted")}}
}
