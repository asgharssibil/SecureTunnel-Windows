// Disposable lab only. The local protocol peers are followed by a common
// remote egress for three fixed public controls. No general proxy or listener
// beyond loopback. Provision by private pipe and never print a profile.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"securetunnel/windows/internal/engine"
	"securetunnel/windows/internal/session"
	"securetunnel/windows/internal/subscription"
	"time"
)

type obj = map[string]any

func ok(b bool) {
	if !b {
		os.Exit(1)
	}
}
func main() {
	ok(os.Getenv("RUNNER_ENVIRONMENT") == "github-hosted" && os.Getenv("GITHUB_ACTIONS") == "true" && len(os.Args) == 2)
	info, e := os.Stdin.Stat()
	ok(e == nil && info.Mode()&os.ModeNamedPipe != 0)
	data, e := io.ReadAll(io.LimitReader(os.Stdin, subscription.MaxBody+1))
	ok(e == nil && len(data) <= subscription.MaxBody)
	r, e := subscription.Parse(string(data))
	clear(data)
	ok(e == nil)
	var raw string
	for _, c := range r.Candidates {
		if c.Protocol() == "vless" {
			raw = c.Original()
			break
		}
	}
	ok(raw != "")
	ctx, stop := context.WithTimeout(context.Background(), 25*time.Second)
	defer stop()
	dns := netip.MustParseAddr("1.1.1.1")
	boot, e := session.NewEndpointBootstrap(dns, session.SecureLookup)
	ok(e == nil)
	addr, _, e := boot(ctx, "vless", raw)
	ok(e == nil && addr.IsGlobalUnicast() && !addr.IsPrivate())
	safe, e := engine.CompileProxyLink(raw, addr, dns)
	ok(e == nil)
	var out struct{ Outbounds []obj }
	ok(json.Unmarshal([]byte(safe), &out) == nil && len(out.Outbounds) == 1 && out.Outbounds[0]["type"] == "vless" && out.Outbounds[0]["tag"] == "proxy")
	stun, e := netip.ParseAddr(os.Args[1])
	ok(e == nil && stun.Is4() && stun.IsGlobalUnicast() && !stun.IsPrivate())
	targets := []obj{}
	for port, peer := range map[int]string{18443: "1.1.1.1:443", 18053: "1.1.1.1:53", 13478: stun.String() + ":19302"} {
		a := netip.MustParseAddrPort(peer)
		entry := obj{"type": "direct", "tag": peer, "listen": "127.0.0.1", "listen_port": port, "override_address": a.Addr().String(), "override_port": a.Port()}
		if port == 18443 {
			entry["network"] = "tcp"
		} else if port == 13478 {
			entry["network"] = "udp"
		}
		targets = append(targets, entry)
	}
	cfg, e := json.Marshal(obj{"log": obj{"disabled": true}, "inbounds": targets, "outbounds": out.Outbounds, "route": obj{"final": "proxy"}})
	ok(e == nil)
	path := filepath.Join(os.Getenv("ProgramFiles"), "SecureTunnel Development", "sing-box.exe")
	cmd := exec.Command(path, "run", "-c", "stdin")
	cmd.Stdin = bytes.NewReader(cfg)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	ok(cmd.Run() == nil)
}
