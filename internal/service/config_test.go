package service

import (
	"encoding/json"
	"strings"
	"testing"
)

const digestA = "5fca2ab7c256a48c38ed22b68b037dfb6b7f9ce5368fa3435c749e0b0edf2537"

func validConfig() Config {
	return Config{
		Version:     1,
		UserSID:     "S-1-5-21-1111111111-2222222222-3333333333-1001",
		PlanRoot:    `C:\ProgramData\SecureTunnel\plans`,
		SessionRoot: `C:\ProgramData\SecureTunnel\sessions`,
		JournalRoot: `C:\ProgramData\SecureTunnel\journal`,
		WfpDLL:      `C:\Program Files\SecureTunnel\SecureTunnelWfp.dll`,
		WfpDLLSHA:   digestA,
		SingBox:     `C:\Program Files\SecureTunnel\engines\sing-box.exe`,
		SingBoxSHA:  digestA,
		TunnelDNS:   "1.1.1.1",
	}
}

func encode(t *testing.T, c Config) []byte {
	t.Helper()
	b, e := json.Marshal(c)
	if e != nil {
		t.Fatalf("encode: %v", e)
	}
	return b
}

func TestParseInstallerConfiguration(t *testing.T) {
	// This is exactly the shape the setup program writes.
	c := validConfig()
	got, e := ParseConfig(encode(t, c))
	if e != nil {
		t.Fatalf("installer configuration rejected: %v", e)
	}
	if got.PlanRoot != c.PlanRoot || got.SingBox != c.SingBox || got.TunnelDNS != "1.1.1.1" {
		t.Fatalf("configuration changed while parsing: %+v", got)
	}
	if got.MonitorSeconds != 20 || got.TransitionSeconds != 45 {
		t.Fatalf("unexpected defaults: %d %d", got.MonitorSeconds, got.TransitionSeconds)
	}
}

func TestParseConfigRejects(t *testing.T) {
	cases := map[string]func(*Config){
		"wrong version":      func(c *Config) { c.Version = 2 },
		"relative plan root": func(c *Config) { c.PlanRoot = `plans` },
		"unclean plan root":  func(c *Config) { c.PlanRoot = `C:\ProgramData\SecureTunnel\..\plans` },
		"unc plan root":      func(c *Config) { c.PlanRoot = `\\server\share\plans` },
		"shared roots":       func(c *Config) { c.JournalRoot = c.PlanRoot },
		"missing wfp digest": func(c *Config) { c.WfpDLLSHA = "" },
		"short digest":       func(c *Config) { c.SingBoxSHA = "abcd" },
		"engine without sha": func(c *Config) { c.SingBoxSHA = "" },
		"sha without engine": func(c *Config) { c.WireGuardSHA = digestA },
		"awg dll without host": func(c *Config) {
			c.AmneziaDLL = `C:\Program Files\SecureTunnel\engines\tunnel.dll`
			c.AmneziaDLLSHA = digestA
		},
		"bad tunnel dns":   func(c *Config) { c.TunnelDNS = "dns.example.test" },
		"negative monitor": func(c *Config) { c.MonitorSeconds = -1 },
		"monitor too slow": func(c *Config) { c.MonitorSeconds = 120 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := validConfig()
			mutate(&c)
			if _, e := ParseConfig(encode(t, c)); e == nil {
				t.Fatalf("%s was accepted", name)
			}
		})
	}
}

func TestParseConfigRejectsUnknownField(t *testing.T) {
	b := encode(t, validConfig())
	b = []byte(strings.Replace(string(b), `"tunnelDns"`, `"allowGlobalBypass":true,"tunnelDns"`, 1))
	if _, e := ParseConfig(b); e == nil {
		t.Fatal("unknown security field was silently ignored")
	}
}

func TestParseConfigRejectsOversize(t *testing.T) {
	b := make([]byte, 64*1024+1)
	for i := range b {
		b[i] = ' '
	}
	if _, e := ParseConfig(b); e == nil {
		t.Fatal("oversized configuration was accepted")
	}
}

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
