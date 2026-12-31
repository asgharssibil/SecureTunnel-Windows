package main

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestGatewayBudget(t *testing.T) {
	if gatewayAttempts*(traceLimit+500*time.Millisecond) >= gatewayStartupLimit || gatewayStartupLimit >= 52*time.Second {
		t.Fatal("overlapping deadlines")
	}
	for _, tc := range []struct {
		name, kind     string
		attempts, code int
	}{
		{"healthy", "ok", 1, 0}, {"slow", "timeout", 5, 25}, {"invalid certificate", "certificate", 1, 31}, {"unreachable", "transport", 5, 32}, {"transient", "recover", 2, 0}, {"cancelled", "cancel", 1, 25}, {"worker lost", "exit", 1, 21},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			done := make(chan error, 1)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			ip, code := awaitGateway(ctx, done, 0, func(c context.Context) exitResult {
				n++
				ok := exitResult{"1.1.1.1", "proxy", "ok", "skip"}
				switch tc.kind {
				case "ok":
					return ok
				case "recover":
					if n >= 2 {
						return ok
					}
				case "cancel":
					cancel()
					return ok
				case "exit":
					done <- io.EOF
					return ok
				}
				return exitResult{"", "proxy", tc.kind, "skip"}
			})
			if n != tc.attempts || code != tc.code || (ip != "") != (code == 0) {
				t.Fatalf("calls=%d code=%d", n, code)
			}
		})
	}
}
func TestGuestSignalsRequireDNSAndRoute(t *testing.T) {
	ok := func() (string, string) { return "1.1.1.1", "ok" }
	initial := exitResult{route: "ok", dns: "skip"}
	r := verifySignals(context.Background(), initial, ok, func(ctx context.Context) (net.Conn, error) { return nil, io.EOF }, func() bool { return true })
	if r.ip != "" || r.https != "ok" || r.dns != "failed" || r.code() != "dns" {
		t.Fatal("DNS did not gate verification")
	}
	r = verifySignals(context.Background(), initial, ok, nil, func() bool { return false })
	if r.ip != "" || r.route != "route" {
		t.Fatal("stale route allowed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r = verifySignals(ctx, initial, ok, nil, nil)
	if r.ip != "" || r.code() != "timeout" {
		t.Fatal("late success")
	}
}
