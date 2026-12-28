package control

import(
 "context"
 "encoding/hex"
 "errors"
 "sync"
 "securetunnel/windows/internal/lifecycle"
)

// Backend is intentionally not provisioned by the production SCM host until
// the system-wide guard, protected installation and data path are qualified.
// Only a trusted service-side registry maps opaque IDs to validated plans.
type Backend interface {
 Status() lifecycle.Status
 Switch(context.Context,lifecycle.Profile)error
 Disconnect(bool)error
}
type hostGuardController interface { SetHostGuard(context.Context,bool) error }
type Lookup func(string)(lifecycle.Profile,error)
type command struct{operation string;profile lifecycle.Profile}
type Dispatcher struct{
 backend Backend
 lookup Lookup
 ctx context.Context
 cancel context.CancelFunc
 done chan struct{}
 mu sync.Mutex
 closed,busy bool
 labMode bool
 pending chan command
 lastError string
 cleanup chan struct{}
 cleanupErr error
}
func NewDispatcher(b Backend,lookup Lookup)(*Dispatcher,error){
 return newDispatcher(b,lookup,false)
}
func newDispatcher(b Backend,lookup Lookup,lab bool)(*Dispatcher,error){
 if b==nil||lookup==nil{return nil,errors.New("backend and trusted registry required")}
 ctx,cancel:=context.WithCancel(context.Background())
 d:=&Dispatcher{backend:b,lookup:lookup,labMode:lab,ctx:ctx,cancel:cancel,done:make(chan struct{}),pending:make(chan command,1)}
 go d.run()
 return d,nil
}
func validID(s string)bool{
 if len(s)!=32{return false}
 for _,c:=range s{if !((c>='0'&&c<='9')||(c>='a'&&c<='f')){return false}}
 _,e:=hex.DecodeString(s);return e==nil
}
func(d *Dispatcher) statusLocked()Response{
 s:=d.backend.Status()
 // Protection is not inferred from a lifecycle state. A scoped or simulated
 // backend cannot establish system-wide protection.
 v:=Response{Version:Version,State:string(s.State),Protection:"Unverified",CanConnect:false,Busy:d.busy,Generation:s.Generation,ErrorCode:d.lastError,LabMode:d.labMode,Engine:s.Engine}
 if b,ok:=d.backend.(interface{RoutePreview()bool});ok&&!d.labMode{v.RoutePreview=b.RoutePreview()}
 if b,ok:=d.backend.(interface{GlobalGuard()bool});ok&&v.RoutePreview{v.GlobalGuard=b.GlobalGuard()}
 if v.ErrorCode==""||v.RoutePreview&&s.ErrorCode!=""{v.ErrorCode=s.ErrorCode}
 if d.closed{v.ErrorCode="SERVICE_STOPPING"}
 return v
}
func(d *Dispatcher) Dispatch(req Request)Response{
 d.mu.Lock();defer d.mu.Unlock()
 if req.Version!=Version{return badResponse("INVALID_REQUEST")}
 if d.closed{return badResponse("SERVICE_STOPPING")}
 if req.Operation=="status"{
  if req.ProfileID!=""{return badResponse("INVALID_REQUEST")}
  return d.statusLocked()
 }
 if d.busy{return badResponse("OPERATION_BUSY")}
 var c command;c.operation=req.Operation
 switch req.Operation{
 case "connect","switch":
  if !validID(req.ProfileID){return badResponse("INVALID_PROFILE_ID")}
  p,e:=d.lookup(req.ProfileID)
  if e!=nil||p.ID!=req.ProfileID{return badResponse("PROFILE_UNAVAILABLE")}
  switch p.Engine{case "AmneziaWG","WireGuard","sing-box":default:return badResponse("PROFILE_UNAVAILABLE")}
  c.profile=p
 case "host-lock","host-unlock":
  if req.ProfileID!=""{return badResponse("INVALID_REQUEST")}
  if _,ok:=d.backend.(hostGuardController);!ok||d.labMode{return badResponse("UNSUPPORTED_OPERATION")}
  st:=d.backend.Status().State
  if st!=lifecycle.Disconnected&&st!=lifecycle.Guarded&&st!=lifecycle.Failed{return badResponse("DISCONNECT_FIRST")}
 case "disconnect":
  if req.ProfileID!=""{return badResponse("INVALID_REQUEST")}
 default:return badResponse("UNSUPPORTED_OPERATION")
 }
 // Exactly one queued/in-flight command. No unbounded requests or stale
 // queued reconnect after a disconnect. The pipe response is immediate.
 d.busy=true;d.lastError=""
 d.pending<-c
 // An accepted command is not a rejection just because the previous
 // session failed. Preserve the previous error in subsequent status
 // queries until the lifecycle operation actually changes state.
 accepted:=d.statusLocked()
 accepted.ErrorCode=""
 return accepted
}
func(d *Dispatcher) run(){
 defer close(d.done)
 for{
  select{
  case <-d.ctx.Done():return
  case c:=<-d.pending:
   if d.ctx.Err()!=nil{return}
   var e error
   if c.operation=="host-lock"||c.operation=="host-unlock"{
    e=d.backend.(hostGuardController).SetHostGuard(d.ctx,c.operation=="host-lock")
   }else if c.operation=="disconnect"{
    // Do not release protection by default. Explicit release needs a
    // qualified product policy and is not exposed by this protocol.
    if b,ok:=d.backend.(interface{DisconnectUser()error});ok{e=b.DisconnectUser()}else{e=d.backend.Disconnect(false)}
   }else{e=d.backend.Switch(d.ctx,c.profile)}
   d.mu.Lock();d.busy=false
   if e!=nil{d.lastError="OPERATION_FAILED"}
   d.mu.Unlock()
  }
 }
}
// Close waits for serialized work and retires the active backend while
// retaining protection. No promise of success if the backend times out.
func(d *Dispatcher) Close(ctx context.Context)error{
 d.mu.Lock()
 if !d.closed{d.closed=true;d.cancel()}
 d.mu.Unlock()
 select{case <-d.done:case <-ctx.Done():return ctx.Err()}
 // A bounded asynchronous cleanup lets SCM report a timeout honestly.
 d.mu.Lock()
 if d.cleanup==nil{
  d.cleanup=make(chan struct{})
  go func(){
   var e error
   if b,ok:=d.backend.(interface{Shutdown()error});ok{e=b.Shutdown()}else{e=d.backend.Disconnect(false)}
   d.mu.Lock();d.cleanupErr=e;close(d.cleanup);d.mu.Unlock()
  }()
 }
 done:=d.cleanup;d.mu.Unlock()
 select{case <-done:d.mu.Lock();defer d.mu.Unlock();return d.cleanupErr;case <-ctx.Done():return ctx.Err()}
}
