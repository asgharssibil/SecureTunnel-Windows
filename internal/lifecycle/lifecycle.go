// Package lifecycle implements platform-neutral connection orchestration.
// Real OS guard and engine adapters are mandatory.
package lifecycle

import (
 "context"
 "errors"
 "sync"
 "time"
)
type State string
const (
 Disconnected State = "Disconnected"
 Connecting State = "Connecting"
 Switching State = "Switching"
 Connected State = "Connected"
 Guarded State = "Guarded"
 Failed State = "Error"
 Disconnecting State = "Disconnecting"
)
type Profile struct { ID string; Engine string }
type Status struct { State State; Generation uint64; ActiveID string; Engine string; ErrorCode string }
// Hold must cover old and target paths. Commit must narrow to a verified session.
type Guard interface {
 Hold(context.Context, Profile) error
 Commit(context.Context, Profile) error
 Release(context.Context) error
}
// GuardVerifier checks the live committed rules without changing them.
// Implementations that enforce network protection must support this before
// production use. Test-only guards may omit it.
type GuardVerifier interface { VerifyCommitted(context.Context,Profile)error }
// Stop must retire observers and data path synchronously. Verify checks actual routing.
type Engine interface {
 Start(context.Context, Profile, uint64) error
 Verify(context.Context) error
 Stop(context.Context) error
}
// DataPathVerifier checks actual authenticated payload transfer only after
// the tunnel permit is installed. A route-ready probe alone is insufficient
// for a qualified production session.
type DataPathVerifier interface{VerifyDataPath(context.Context)error}
// ModeRestrictedEngine declares a policy that cannot safely run under
// every kill-switch mode. Check before changing any active session.
type ModeRestrictedEngine interface{AllowsKillMode(KillMode)bool}
type Factory interface {
 Validate(context.Context, Profile) error
 New(Profile) (Engine,error)
}
type Manager struct {
 operation sync.Mutex
 mu sync.RWMutex
 status Status
 current Engine
 guard Guard
 factory Factory
 timeout time.Duration
 mode KillMode
 requireDataPath bool
}
func New(g Guard,f Factory,timeout time.Duration)(*Manager,error){
 if g==nil || f==nil || timeout<=0 {return nil,errors.New("guard, factory and positive timeout required")}
 return &Manager{guard:g,factory:f,timeout:timeout,status:Status{State:Disconnected},mode:Strict},nil
}
func(m *Manager) Status()Status{m.mu.RLock();defer m.mu.RUnlock();return m.status}
func(m *Manager) publish(state State,code string,p Profile){
 m.mu.Lock();defer m.mu.Unlock()
 m.status.State=state;m.status.ErrorCode=code;m.status.ActiveID=p.ID;m.status.Engine=p.Engine
}
func(m *Manager) next()uint64{m.mu.Lock();defer m.mu.Unlock();m.status.Generation++;return m.status.Generation}
func(m *Manager) invoke(f func(context.Context)error)error{
 c,cancel:=context.WithTimeout(context.Background(),m.timeout);defer cancel();return f(c)
}
func(m *Manager) Switch(ctx context.Context,p Profile)error{
 m.operation.Lock();defer m.operation.Unlock()
 if err:=ctx.Err();err!=nil{return err}
 if p.ID==""||p.Engine==""{return errors.New("invalid target")}
 if err:=m.invoke(func(c context.Context)error{return m.factory.Validate(c,p)});err!=nil{return errors.New("target validation failed")}
 replacement,err:=m.factory.New(p)
 if err!=nil||replacement==nil{return errors.New("engine unavailable")}
 if _,ok:=replacement.(DataPathVerifier);m.requireDataPath&&!ok{return errors.New("authenticated data-path verifier required")}
 if v,ok:=replacement.(ModeRestrictedEngine);ok&&!v.AllowsKillMode(m.mode){return errors.New("engine policy conflicts with kill-switch mode")}
 // While the old tunnel still owns routes, resolving the new physical
 // endpoint can select that tunnel or fail. First establish a block-only
 // hold, retire the old engine, then resolve the replacement path.
 hadCurrent:=m.current!=nil
 firstHold:=p;if hadCurrent{firstHold=Profile{}}
 if err=m.invoke(func(c context.Context)error{return m.guard.Hold(c,firstHold)});err!=nil{
  return m.protectionFailure("GUARD_HOLD_FAILED")
 }
 s:=Connecting;if hadCurrent{s=Switching}
 generation:=m.next();m.publish(s,"",Profile{})
 if m.current!=nil{
  if err=m.invoke(m.current.Stop);err!=nil{if e:=m.invoke(func(c context.Context)error{return m.guard.Hold(c,Profile{})});e!=nil{return m.protectionFailure("OLD_ENGINE_STOP_FAILED_HOLD_FAILED")}
   m.publish(Guarded,"OLD_ENGINE_STOP_FAILED",Profile{});return errors.New("previous engine did not retire")}
  m.current=nil
 }
 if ctx.Err()!=nil{return m.reholdAbort("OPERATION_CANCELED")}
 if hadCurrent{
  if err=m.invoke(func(c context.Context)error{return m.guard.Hold(c,p)});err!=nil{return m.reholdAbort("TARGET_HOLD_FAILED")}
 }
 if ctx.Err()!=nil{return m.reholdAbort("OPERATION_CANCELED")}
 m.current=replacement
 if err=m.invoke(func(c context.Context)error{return replacement.Start(c,p,generation)});err!=nil{return m.reholdAbort("ENGINE_START_FAILED")}
 if err=m.invoke(replacement.Verify);err!=nil{return m.reholdAbort("ROUTE_VERIFICATION_FAILED")}
 if err=m.invoke(func(c context.Context)error{return m.guard.Commit(c,p)});err!=nil{return m.reholdAbort("GUARD_COMMIT_FAILED")}
 if v,ok:=m.guard.(GuardVerifier);ok{
  if err=m.invoke(func(c context.Context)error{return v.VerifyCommitted(c,p)});err!=nil{return m.reholdAbort("GUARD_READBACK_FAILED")}
 }
 if v,ok:=replacement.(DataPathVerifier);ok{
  if err=m.invoke(v.VerifyDataPath);err!=nil{return m.reholdAbort("DATA_PATH_VERIFICATION_FAILED")}
 }
 if m.mode==Off{
  // Off disables persistent connected-session blocking, not the
  // transition guard. Never release before authenticated payload proof.
  if err=m.invoke(m.guard.Release);err!=nil{return m.reholdAbort("GUARD_RELEASE_FAILED")}
 }
 m.publish(Connected,"",p);return nil
}
// Reestablish a complete hold without any physical endpoint exception
// before retiring a failed or unverified engine.
func(m *Manager) reholdAbort(code string)error{
 if e:=m.invoke(func(c context.Context)error{return m.guard.Hold(c,Profile{})});e!=nil{return m.protectionFailure(code+"_HOLD_FAILED")}
 return m.abort(code)
}
// Protection is unknown: retire the engine best-effort, invalidate observers,
// never claim Guarded and never release any residual WFP rules.
func(m *Manager) protectionFailure(code string)error{
 m.next();m.publish(Failed,code,Profile{})
 if m.current!=nil{
  if m.invoke(m.current.Stop)==nil{m.current=nil}else{code+="_CLEANUP_FAILED"}
 }
 m.publish(Failed,code,Profile{});return errors.New(code)
}
func(m *Manager) abort(code string)error{
 m.next()
 if m.current!=nil{if m.invoke(m.current.Stop)==nil{m.current=nil}else{code+="_CLEANUP_FAILED"}}
 if m.mode==Off&&m.current==nil{
  // A failed operation is still an error. Remove our temporary hold only
  // after the engine has retired; never release on an unconfirmed stop.
  if e:=m.invoke(m.guard.Release);e!=nil{m.publish(Failed,code+"_RELEASE_FAILED",Profile{});return errors.New(code+"_RELEASE_FAILED")}
  m.publish(Failed,code,Profile{});return errors.New(code)
 }
 m.publish(Guarded,code,Profile{});return errors.New(code)
}
// Call asynchronously: Stop must not wait for ReportFailure.
func(m *Manager) ReportFailure(generation uint64)bool{
 m.operation.Lock();defer m.operation.Unlock()
 st:=m.Status()
 if st.Generation!=generation||st.State!=Connected{return false}
 _=m.reholdAbort("ENGINE_LOST");return true
}
func(m *Manager) Disconnect(release bool)error{
 m.operation.Lock();defer m.operation.Unlock()
 return m.disconnectLocked(release)
}
func(m *Manager) disconnectLocked(release bool)error{
 if err:=m.invoke(func(c context.Context)error{return m.guard.Hold(c,Profile{})});err!=nil{return m.protectionFailure("GUARD_HOLD_FAILED")}
 m.next();m.publish(Disconnecting,"",Profile{})
 if m.current!=nil{
 if err:=m.invoke(m.current.Stop);err!=nil{m.publish(Guarded,"ENGINE_STOP_FAILED",Profile{});return errors.New("engine cleanup failed")}
 m.current=nil
 }
 if !release{m.publish(Guarded,"",Profile{});return nil}
 if err:=m.invoke(m.guard.Release);err!=nil{m.publish(Failed,"GUARD_RELEASE_FAILED",Profile{});return errors.New("protection release failed")}
 m.publish(Disconnected,"",Profile{});return nil
}

// CheckCurrent revalidates the live engine under the same serialization lock
// used for transitions. A stale monitoring generation can never affect a
// replacement. Call only from a bounded periodic service monitor; the probe
// must be cooperative and must not perform unapproved external requests.
func(m *Manager) CheckCurrent(generation uint64)bool{
 m.operation.Lock();defer m.operation.Unlock()
 st:=m.Status()
 if st.Generation!=generation||st.State!=Connected||m.current==nil{return false}
 p:=Profile{ID:st.ActiveID,Engine:st.Engine}
 if v,ok:=m.guard.(GuardVerifier);ok&&m.mode!=Off{
  if e:=m.invoke(func(c context.Context)error{return v.VerifyCommitted(c,p)});e!=nil{
   _=m.reholdAbort("GUARD_POLICY_LOST");return false
  }
 }
 if e:=m.invoke(m.current.Verify);e!=nil{_=m.reholdAbort("DATA_PATH_LOST");return false}
 if v,ok:=m.current.(DataPathVerifier);ok{
  if e:=m.invoke(v.VerifyDataPath);e!=nil{_=m.reholdAbort("DATA_PATH_LOST");return false}
 }
 return true
}
// Monitor is intentionally not started by the incomplete production service.
// It detects an unverified path even while the engine process remains alive.
func(m *Manager) Monitor(ctx context.Context,interval time.Duration)error{
 if interval<250*time.Millisecond||interval>time.Minute{return errors.New("invalid monitoring interval")}
 t:=time.NewTicker(interval);defer t.Stop()
 for{select{case <-ctx.Done():return nil;case <-t.C:
  s:=m.Status();if s.State==Connected{m.CheckCurrent(s.Generation)}else if m.Mode()==Strict{m.checkIdleHold()}
 }}
}
