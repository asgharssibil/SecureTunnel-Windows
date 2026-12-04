//go:build windows
package control
import("context";"encoding/json";"fmt";"os";"sync/atomic";"testing";"time";winio "github.com/tailscale/go-winio";"golang.org/x/sys/windows")
func TestAuthenticatedProvisionPipe(t *testing.T){
 token,e:=windows.GetCurrentProcessToken().GetTokenUser();if e!=nil{t.Fatal(e)}
 sid:=token.User.Sid.String()
 name:=fmt.Sprintf("\\\\.\\pipe\\SecureTunnel.Provision.Test.%d.%d",os.Getpid(),time.Now().UnixNano())
 l,e:=Listen(name,sid);if e!=nil{t.Fatal(e)}
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
 var calls atomic.Int32
 done:=make(chan error,1)
 go func(){done<-ServeProvision(ctx,l,sid,func(_ context.Context,p ProvisionRequest)error{calls.Add(1);return nil})}()
 defer func(){cancel();select{case e:=<-done:if e!=nil{t.Error(e)};case <-time.After(12*time.Second):t.Error("provision shutdown timed out")}}()
 p:=ProvisionRequest{Version:1,ProfileID:"0123456789abcdef0123456789abcdef",Protocol:"trojan",Original:"trojan://synthetic-secret@example.test:443"}
 invoke:=func(ident bool)Response{
  t.Helper()
  if ident{
   c,e:=winio.DialPipeAccessImpLevel(ctx,name,windows.GENERIC_READ|windows.GENERIC_WRITE,winio.PipeImpLevelIdentification);if e!=nil{t.Fatal(e)}
   defer c.Close();_=c.SetDeadline(time.Now().Add(5*time.Second));if e=WriteProvision(c,p);e!=nil{t.Fatal(e)}
   var v Response;if e=json.NewDecoder(c).Decode(&v);e!=nil{t.Fatal(e)};return v
  }
  c,e:=winio.DialPipeAccessImpLevel(ctx,name,windows.GENERIC_READ|windows.GENERIC_WRITE,winio.PipeImpLevelAnonymous);if e!=nil{t.Fatal(e)}
  defer c.Close();_=c.SetDeadline(time.Now().Add(5*time.Second));if e=WriteProvision(c,p);e!=nil{t.Fatal(e)}
  var v Response;if e=json.NewDecoder(c).Decode(&v);e!=nil{t.Fatal(e)};return v
 }
 if v:=invoke(false);v.ErrorCode!="ACCESS_DENIED"||calls.Load()!=0{t.Fatal("anonymous provision accepted",v)}
 if v:=invoke(true);v.ErrorCode!=""||v.CanConnect||calls.Load()!=1{t.Fatal("identified provision rejected",v)}
}
