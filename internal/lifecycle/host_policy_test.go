package lifecycle

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestHostLockStrictAndIndependent(t *testing.T) {
	c := context.Background()
	f, g := &fake{}, &fake{}
	scoped, global := modeGuard{f}, modeGuard{g}
	m, _ := NewWithMode(c, scoped, f, time.Second, Smart)
	var saved bool
	save := func(v bool) error { saved = v; return nil }
	if m.Mode() != Smart || m.Status().State != Disconnected || len(g.events) != 0 {
		t.Fatal("unexpected startup block")
	}
	if m.ChangeHostPolicy(c, true, scoped, global, save) != nil || !saved || m.Status().State != Guarded || m.Mode() != Strict {
		t.Fatal("failed to arm")
	}
	if m.Switch(c, a) != nil {
		t.Fatal("connect")
	}
	if m.ChangeHostPolicy(c, false, scoped, global, save) == nil || !saved {
		t.Fatal("released while active")
	}
	if !m.ReportFailure(m.Status().Generation) || m.Status().State != Guarded {
		t.Fatal("loss not held")
	}
	if m.Switch(c, a) != nil || m.DisconnectUser() != nil || m.Shutdown() != nil || !saved || m.Status().State != Guarded || strings.Contains(strings.Join(g.events, ","), "release") {
		t.Fatal("manual stop or shutdown released")
	}
	if m.ChangeHostPolicy(c, false, scoped, global, func(bool) error { return errors.New("storage") }) == nil || m.Mode() != Strict || g.events[len(g.events)-1] != "hold" {
		t.Fatal("failed save did not rearm")
	}
	if m.ChangeHostPolicy(c, false, scoped, global, save) != nil || saved || m.Mode() != Smart || m.Status().State != Disconnected {
		t.Fatal("cannot disable")
	}
	n := len(g.events)
	if m.Switch(c, a) != nil || m.DisconnectUser() != nil || len(g.events) != n {
		t.Fatal("global rules touched while off")
	}
}
