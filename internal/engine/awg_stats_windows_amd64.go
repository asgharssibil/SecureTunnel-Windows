//go:build windows && amd64

package engine

import(
 "context"
 "errors"
 "time"
 winio "github.com/tailscale/go-winio"
 "golang.org/x/sys/windows"
 "golang.org/x/sys/windows/svc"
)

// AWGPeerStats queries only the owned live SCM worker. Raw UAPI output is
// secret-bearing and is never returned. PID matching prevents accepting a
// different pipe endpoint; production still requires trusted installation ACLs.
func(w *WireGuard)AWGPeerStats(ctx context.Context,peerHex string)(PeerStats,error){
 bad:=errors.New("native AWG statistics unavailable")
 w.mu.Lock()
 if w.engineName!="AmneziaWG"||w.service==nil||w.stopping{w.mu.Unlock();return PeerStats{},bad}
 service,generation:=w.service,w.generation
 status,e:=service.Query();w.mu.Unlock()
 if e!=nil||status.State!=svc.Running||status.ProcessId==0{return PeerStats{},bad}
 cctx,cancel:=context.WithTimeout(ctx,3*time.Second);defer cancel()
 c,e:=winio.DialPipeContext(cctx,`\\.\pipe\ProtectedPrefix\Administrators\AmneziaWG\SecureTunnelAWG`)
 if e!=nil{return PeerStats{},bad}
 defer c.Close()
 raw,ok:=c.(interface{Fd()uintptr});if !ok{return PeerStats{},bad}
 var pid uint32
 if e=windows.GetNamedPipeServerProcessId(windows.Handle(raw.Fd()),&pid);e!=nil||pid!=status.ProcessId{return PeerStats{},bad}
 deadline,_:=cctx.Deadline();if e=c.SetDeadline(deadline);e!=nil{return PeerStats{},bad}
 if _,e=c.Write([]byte("get=1\n\n"));e!=nil{return PeerStats{},bad}
 result,e:=ParseAWGPeerStats(c,peerHex);if e!=nil{return PeerStats{},bad}
 w.mu.Lock();defer w.mu.Unlock()
 if w.service!=service||w.generation!=generation||w.stopping{return PeerStats{},bad}
 status,e=w.service.Query();if e!=nil||status.State!=svc.Running||status.ProcessId!=pid{return PeerStats{},bad}
 return result,nil
}
