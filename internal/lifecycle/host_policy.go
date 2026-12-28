package lifecycle

import (
	"context"
	"errors"
)

// ChangeHostPolicy is the only mode transition. The caller owns both
// backends (sharing the installation journal). Never release one while an
// engine is running or when its retirement is uncertain. This operation
// does not own, add, remove, or reconfigure any VM switch or port rule.
func (m *Manager) ChangeHostPolicy(ctx context.Context, enable bool, scoped, global Guard, save func(bool) error) error {
	m.operation.Lock()
	defer m.operation.Unlock()
	bad := errors.New("host protection change unavailable")
	if ctx.Err() != nil || scoped == nil || global == nil || save == nil || m.current != nil {
		return bad
	}
	if _, ok := global.(GuardVerifier); !ok {
		return bad
	}
	if _, ok := scoped.(GuardVerifier); !ok {
		return bad
	}
	s := m.Status()
	if s.State != Guarded && s.State != Disconnected && s.State != Failed {
		return bad
	}
	set := func(g Guard, mode KillMode) {
		m.guard = g
		m.mu.Lock()
		m.mode = mode
		m.mu.Unlock()
		m.next()
	}
	hold := func(c context.Context) error { return global.Hold(c, Profile{}) }
	if enable {
		// Commit intent first. Recovery will never interpret an interrupted
		// activation as permission to tear down a global policy.
		if err := save(true); err != nil {
			return bad
		}
		set(global, Strict)
		if m.invoke(hold) != nil {
			return m.protectionFailure("HOST_LOCK_UNVERIFIED")
		}
		m.publish(Guarded, "", Profile{})
		return nil
	}
	if m.mode != Strict {
		return bad
	}
	// Leave the durable bit on until the operator-requested removal and
	// readback have both completed. Re-arm on any uncertain outcome.
	if m.invoke(global.Release) != nil || save(false) != nil {
		if m.invoke(hold) != nil {
			return m.protectionFailure("HOST_LOCK_UNVERIFIED")
		}
		m.publish(Guarded, "HOST_UNLOCK_FAILED", Profile{})
		return bad
	}
	set(scoped, Smart)
	m.publish(Disconnected, "", Profile{})
	return nil
}

// Recheck the idle block as well as connected sessions. A transient
// readback failure must not result in a release.
func (m *Manager) checkIdleHold() {
	if !m.operation.TryLock() {
		return
	}
	defer m.operation.Unlock()
	if m.mode != Strict || m.current != nil {
		return
	}
	v, ok := m.guard.(interface{ VerifyHold(context.Context) error })
	if !ok {
		return
	}
	if m.invoke(v.VerifyHold) == nil && m.Status().State == Guarded {
		return
	}
	if m.invoke(func(c context.Context) error { return m.guard.Hold(c, Profile{}) }) != nil {
		m.protectionFailure("HOST_LOCK_UNVERIFIED")
	} else {
		m.publish(Guarded, "", Profile{})
	}
}
