//go:build windows

package control
import(
 "context"
 "encoding/json"
 "errors"
 "net"
 "io"
 "time"
 "unsafe"
 winio "github.com/tailscale/go-winio"
 "golang.org/x/sys/windows"
)
// expectedProvisionServer validates SCM identity BEFORE transmitting any
// credentials. The trusted installer must also protect the SCM image path.
// This is the least-privilege SCM query, not mgr.Connect (all access).
func expectedProvisionServer(c net.Conn)bool{
 fd,ok:=c.(interface{Fd()uintptr});if !ok{return false}
 var pid uint32
 if windows.GetNamedPipeServerProcessId(windows.Handle(fd.Fd()),&pid)!=nil||pid==0{return false}
 scm,e:=windows.OpenSCManager(nil,nil,windows.SC_MANAGER_CONNECT);if e!=nil{return false};defer windows.CloseServiceHandle(scm)
 name,e:=windows.UTF16PtrFromString("SecureTunnelWindows");if e!=nil{return false}
 service,e:=windows.OpenService(scm,name,windows.SERVICE_QUERY_STATUS);if e!=nil{return false};defer windows.CloseServiceHandle(service)
 var status windows.SERVICE_STATUS_PROCESS;var size uint32
 if windows.QueryServiceStatusEx(service,windows.SC_STATUS_PROCESS_INFO,(*byte)(unsafe.Pointer(&status)),uint32(unsafe.Sizeof(status)),&size)!=nil{return false}
 return status.CurrentState==windows.SERVICE_RUNNING&&status.ProcessId==pid
}
// ProvisionCandidate is intentionally separate from connection commands.
// It never writes secrets to stdout, argv or a pipe not owned by the SCM
// service. Only the explicit provision-only development SCM exposes this endpoint.
func ProvisionCandidate(ctx context.Context,p ProvisionRequest)error{
 return provisionCandidate(ctx,ProvisionPipeName,p,expectedProvisionServer)
}
func provisionCandidate(ctx context.Context,pipe string,p ProvisionRequest,verify func(net.Conn)bool)error{
 bad:=errors.New("service provisioning unavailable or rejected")
 if validateProvision(p)!=nil||verify==nil{return bad}
 ctx,cancel:=context.WithTimeout(ctx,12*time.Second);defer cancel()
 c,e:=winio.DialPipeAccessImpLevel(ctx,pipe,windows.GENERIC_READ|windows.GENERIC_WRITE,winio.PipeImpLevelIdentification);if e!=nil{return bad}
 defer c.Close()
 stop:=context.AfterFunc(ctx,func(){_ = c.Close()});defer stop()
 deadline,_:=ctx.Deadline();if c.SetDeadline(deadline)!=nil||!verify(c){return bad}
 if WriteProvision(c,p)!=nil{return bad}
 d:=json.NewDecoder(io.LimitReader(c,MaxFrame));d.DisallowUnknownFields()
 var reply Response
 // The acknowledgement carries the live service state, which may be
 // Connected when a second profile is provisioned during a session.
 // Only the absence of an error is a provisioning success.
 if d.Decode(&reply)!=nil||reply.Version!=Version||reply.ErrorCode!=""||reply.Busy{return bad}
 return nil
}
