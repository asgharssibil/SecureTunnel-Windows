package main

import (
	"context"
	"time"
)

// The PowerShell supervisor allows 52s including process startup and retirement.
const gatewayStartupLimit = 45 * time.Second
const gatewayAttempts = 5

func awaitGateway(ctx context.Context, done <-chan error, pause time.Duration, probe func(context.Context) exitResult) (string, int) {
	last := 25
	for i := 0; i < gatewayAttempts; i++ {
		select {
		case <-ctx.Done():
			return "", 25
		case <-done:
			return "", 21
		case <-time.After(pause):
		}
		if ctx.Err() != nil {
			return "", 25
		}
		r := probe(ctx)
		if ctx.Err() != nil {
			return "", 25
		}
		select {
		case <-done:
			return "", 21
		default:
		}
		switch r.code() {
		case "ok":
			if r.ip != "" {
				return r.ip, 0
			}
			return "", 35
		case "certificate", "roots":
			return "", 31
		case "timeout":
			last = 25
		case "http":
			last = 33
		case "body":
			last = 34
		default:
			last = 32
		}
	}
	return "", last
}
