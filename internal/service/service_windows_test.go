//go:build windows && amd64

package service

import "testing"

func TestTunnelAdapterNames(t *testing.T) {
	for engine, want := range map[string]string{
		"AmneziaWG": "SecureTunnelAWG",
		"WireGuard": "SecureTunnelWG",
		"sing-box":  "SecureTunnelProxy",
		"":          "",
		"openvpn":   "",
	} {
		if got := tunnelAdapterName(engine); got != want {
			t.Fatalf("tunnelAdapterName(%q) = %q, want %q", engine, got, want)
		}
	}
}
