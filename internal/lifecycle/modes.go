package lifecycle

import("context";"errors";"time")

// KillMode expresses desired policy, not an assertion of OS-wide protection.
// All modes use a transition hold while replacing engines. Off releases it
// after a verified start. Smart holds on unexpected loss; explicit disconnect
// releases. Strict retains a hold after an explicit disconnect and can arm
// protection at startup. Production requires a qualified native guard.
type KillMode string
const(Off KillMode="Off";Smart KillMode="Smart";Strict KillMode="Strict")
func NewWithMode(ctx context.Context,g Guard,f Factory,timeout time.Duration,mode KillMode)(*Manager,error){
 if mode!=Off&&mode!=Smart&&mode!=Strict{return nil,errors.New("invalid kill switch mode")}
 if _,ok:=g.(GuardVerifier);!ok{return nil,errors.New("guard readback required")}
 m,e:=New(g,f,timeout);if e!=nil{return nil,e}
 m.mode=mode
 if e=ctx.Err();e!=nil{return nil,e}
 if mode==Strict{
  if e=m.invoke(func(c context.Context)error{return g.Hold(c,Profile{})});e!=nil{return nil,errors.New("strict startup protection unverified")}
  m.publish(Guarded,"",Profile{})
 }
 return m,nil
}
// Restore a previously armed Smart policy before exposing the service pipe.
func(m *Manager)RestoreHold()error{
 m.operation.Lock();defer m.operation.Unlock()
 if m.current!=nil||m.mode!=Smart{return errors.New("invalid recovery")}
 if e:=m.invoke(func(c context.Context)error{return m.guard.Hold(c,Profile{})});e!=nil{return e}
 m.publish(Guarded,"RECOVERED",Profile{})
 return nil
}
func(m *Manager)Mode()KillMode{return m.mode}
// Mode is immutable for the lifetime of the manager. The service must stop
// and reconcile its journal before changing modes; no live implicit release.
func(m *Manager)DisconnectUser()error{
 m.operation.Lock();defer m.operation.Unlock()
 return m.disconnectLocked(m.mode!=Strict)
}
// Smart preserves protection on unexpected service shutdown while active,
// but does not unexpectedly block a machine that was explicitly disconnected.
func(m *Manager)Shutdown()error{
 m.operation.Lock();defer m.operation.Unlock()
 if m.current==nil&&m.Status().State==Disconnected{return nil}
 return m.disconnectLocked(m.mode==Off)
}

// NewDataVerifiedManager requires the data-transfer verifier for every
// engine. System-wide guard qualification remains a separate prerequisite;
// this constructor does not certify a scoped WFP adapter as global.
func NewDataVerifiedManager(ctx context.Context,g Guard,f Factory,timeout time.Duration,mode KillMode)(*Manager,error){
 m,e:=NewWithMode(ctx,g,f,timeout,mode);if e!=nil{return nil,e};m.requireDataPath=true;return m,nil
}

// WithIdleBootstrap serializes an administrator-approved DNS bootstrap
// with engine start/stop and monitor recovery. It never waits behind a
// transition, never changes a live session, and restores the previous
// idle guard policy even on a failed/canceled lookup.
func(m *Manager)WithIdleBootstrap(ctx context.Context,fn func(context.Context)error)error{
 bad:=errors.New("idle bootstrap unavailable")
 if fn==nil||ctx.Err()!=nil||!m.operation.TryLock(){return bad}
 defer m.operation.Unlock()
 s:=m.Status()
 if m.current!=nil||(s.State!=Disconnected&&s.State!=Guarded){return bad}
 if e:=m.invoke(func(c context.Context)error{return m.guard.Hold(c,Profile{})});e!=nil{return m.protectionFailure("BOOTSTRAP_HOLD_FAILED")}
 lookupErr:=fn(ctx)
 // Reestablish block-only hold before any permitted release. Cleanup
 // is independent of request cancellation.
 if e:=m.invoke(func(c context.Context)error{return m.guard.Hold(c,Profile{})});e!=nil{return m.protectionFailure("BOOTSTRAP_RESTORE_FAILED")}
 if s.State==Disconnected&&m.mode!=Strict{
  if e:=m.invoke(m.guard.Release);e!=nil{return m.protectionFailure("BOOTSTRAP_RELEASE_FAILED")}
 }
 if lookupErr!=nil||ctx.Err()!=nil{return bad}
 return nil
}
