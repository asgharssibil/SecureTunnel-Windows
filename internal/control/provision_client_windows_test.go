//go:build windows
package control
import("context";"fmt";"net";"os";"sync/atomic";"testing";"time";"golang.org/x/sys/windows")
func TestProvisionClientRejectsUntrustedServer(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
 user,e:=windows.GetCurrentProcessToken().GetTokenUser();if e!=nil{t.Fatal(e)}
 name:=fmt.Sprintf("\\\\.\\pipe\\SecureTunnel.Provision.Client.%d.%d",os.Getpid(),time.Now().UnixNano())
 listener,e:=Listen(name,user.User.Sid.String());if e!=nil{t.Fatal(e)}
 var calls atomic.Int32
 done:=make(chan error,1)
 go func(){done<-ServeProvision(ctx,listener,user.User.Sid.String(),func(context.Context,ProvisionRequest)error{calls.Add(1);return nil})}()
 defer func(){cancel();select{case e:=<-done:if e!=nil{t.Error(e)};case <-time.After(12*time.Second):t.Error("server shutdown timeout")}}()
 p:=ProvisionRequest{Version:1,ProfileID:"0123456789abcdef0123456789abcdef",Protocol:"trojan",Original:"trojan://synthetic-secret@example.test:443"}
 if e=provisionCandidate(ctx,name,p,expectedProvisionServer);e==nil||calls.Load()!=0{t.Fatal("unregistered server accepted")}
 if e=provisionCandidate(ctx,name,p,func(net.Conn)bool{return false});e==nil||calls.Load()!=0{t.Fatal("rejected identity accepted")}
 // In-process fixture only; production never accepts a supplied verifier.
 verify:=func(c net.Conn)bool{fd,ok:=c.(interface{Fd()uintptr});if !ok{return false};var pid uint32;return windows.GetNamedPipeServerProcessId(windows.Handle(fd.Fd()),&pid)==nil&&pid==uint32(os.Getpid())}
 if e=provisionCandidate(ctx,name,p,verify);e!=nil||calls.Load()!=1{t.Fatal("verified fixture rejected",e)}
}
