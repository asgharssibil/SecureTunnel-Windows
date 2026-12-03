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
// Stop must retire observers and data path synchronously. Verify checks actual routing.
type Engine interface {
 Start(context.Context, Profile, uint64) error
 Verify(context.Context) error
 Stop(context.Context) error
}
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
}
func New(g Guard,f Factory,timeout time.Duration)(*Manager,error){
 if g==nil || f==nil || timeout<=0 {return nil,errors.New("guard, factory and positive timeout required")}
 return &Manager{guard:g,factory:f,timeout:timeout,status:Status{State:Disconnected}},nil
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
 if err=m.invoke(func(c context.Context)error{return m.guard.Hold(c,p)});err!=nil{
  m.publish(Failed,"GUARD_HOLD_FAILED",Profile{});return errors.New("protection could not be established")
 }
 s:=Connecting;if m.current!=nil{s=Switching}
 generation:=m.next();m.publish(s,"",Profile{})
 if m.current!=nil{
  if err=m.invoke(m.current.Stop);err!=nil{m.publish(Guarded,"OLD_ENGINE_STOP_FAILED",Profile{});return errors.New("previous engine did not retire")}
  m.current=nil
 }
 m.current=replacement
 if err=m.invoke(func(c context.Context)error{return replacement.Start(c,p,generation)});err!=nil{return m.abort("ENGINE_START_FAILED")}
 if err=m.invoke(replacement.Verify);err!=nil{return m.abort("ROUTE_VERIFICATION_FAILED")}
 if err=m.invoke(func(c context.Context)error{return m.guard.Commit(c,p)});err!=nil{return m.abort("GUARD_COMMIT_FAILED")}
 m.publish(Connected,"",p);return nil
}
func(m *Manager) abort(code string)error{
 m.next()
 if m.current!=nil{if m.invoke(m.current.Stop)==nil{m.current=nil}else{code+="_CLEANUP_FAILED"}}
 m.publish(Guarded,code,Profile{});return errors.New(code)
}
// Call asynchronously: Stop must not wait for ReportFailure.
func(m *Manager) ReportFailure(generation uint64)bool{
 m.operation.Lock();defer m.operation.Unlock()
 st:=m.Status()
 if st.Generation!=generation||st.State!=Connected{return false}
 if err:=m.invoke(func(c context.Context)error{return m.guard.Hold(c,Profile{ID:st.ActiveID,Engine:st.Engine})});err!=nil{
 m.next();m.publish(Failed,"GUARD_HOLD_FAILED",Profile{});return true
 }
 _=m.abort("ENGINE_LOST");return true
}
func(m *Manager) Disconnect(release bool)error{
 m.operation.Lock();defer m.operation.Unlock()
 if err:=m.invoke(func(c context.Context)error{return m.guard.Hold(c,Profile{})});err!=nil{m.publish(Failed,"GUARD_HOLD_FAILED",Profile{});return errors.New("protection unknown")}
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
 if e:=m.invoke(m.current.Verify);e==nil{return true}
 p:=Profile{ID:st.ActiveID,Engine:st.Engine}
 if e:=m.invoke(func(c context.Context)error{return m.guard.Hold(c,p)});e!=nil{
  m.next();m.publish(Failed,"GUARD_HOLD_FAILED",Profile{});return false
 }
 _=m.abort("DATA_PATH_LOST");return false
}
// Monitor is intentionally not started by the incomplete production service.
// It detects an unverified path even while the engine process remains alive.
func(m *Manager) Monitor(ctx context.Context,interval time.Duration)error{
 if interval<250*time.Millisecond||interval>time.Minute{return errors.New("invalid monitoring interval")}
 t:=time.NewTicker(interval);defer t.Stop()
 for{select{case <-ctx.Done():return nil;case <-t.C:
  s:=m.Status();if s.State==Connected{m.CheckCurrent(s.Generation)}
 }}
}
