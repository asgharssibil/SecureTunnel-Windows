//go:build windows

package control
import("context";"errors";"net";"sync";"time";winio "github.com/tailscale/go-winio";"golang.org/x/sys/windows")
const PipeName=`\\.\pipe\SecureTunnel.Windows.Control.v1`
// Only LocalSystem, administrators and the explicitly enrolled user are allowed.
// Reject network logons as defense in depth; go-winio rejects remote clients.
func Descriptor(userSID string)(string,error){
 sid,e:=windows.StringToSid(userSID);if e!=nil||sid.String()!=userSID{return "",errors.New("invalid enrolled user SID")}
 // Reject group/well-known account SIDs: only local/domain user or Entra user form.
 // Installer must still resolve and verify that this is the intended interactive user.
 if !(sid.IsValid()&&(hasPrefix(userSID,"S-1-5-21-")||hasPrefix(userSID,"S-1-12-1-"))){return "",errors.New("unsupported user SID")}
 return "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;"+userSID+")",nil
}
func hasPrefix(s,p string)bool{return len(s)>=len(p)&&s[:len(p)]==p}
func Listen(name,userSID string)(net.Listener,error){
 d,e:=Descriptor(userSID);if e!=nil{return nil,e}
 return winio.ListenPipe(name,&winio.PipeConfig{SecurityDescriptor:d,InputBufferSize:4096,OutputBufferSize:4096})
}
func Serve(ctx context.Context,l net.Listener,status func()Response)error{
 var wg sync.WaitGroup
 stop:=make(chan struct{});defer close(stop)
 go func(){select{case <-ctx.Done():_ = l.Close();case <-stop:}}()
 defer func(){_ = l.Close();wg.Wait()}()
 slots:=make(chan struct{},8)
 for{
  c,e:=l.Accept();if e!=nil{if ctx.Err()!=nil{return nil};return errors.New("control pipe accept failed")}
  select{case slots<-struct{}{}:default:_=c.Close();continue}
  wg.Add(1);go func(c net.Conn){defer wg.Done();defer func(){<-slots}();defer c.Close()
   _=c.SetDeadline(time.Now().Add(3*time.Second))
   _=Write(c,Handle(c,status))
  }(c)
 }
}
