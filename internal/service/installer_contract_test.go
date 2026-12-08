//go:build windows

// The service configuration is a Windows artifact: its path rules
// use Windows semantics, so these tests run on the Windows CI leg.

package service

import "testing"

// This is the exact document installer/setup/Installer.cs serializes. The
// setup program is C# and the service is Go, so nothing else checks that the
// two sides agree on field names. If this test fails, a real install would
// produce a service that refuses to start.
const installerWrittenConfig = `{
  "version": 1,
  "userSid": "S-1-5-21-1111111111-2222222222-3333333333-1001",
  "planRoot": "C:\\ProgramData\\SecureTunnel\\plans",
  "sessionRoot": "C:\\ProgramData\\SecureTunnel\\sessions",
  "journalRoot": "C:\\ProgramData\\SecureTunnel\\journal",
  "wfpDll": "C:\\Program Files\\SecureTunnel\\SecureTunnelWfp.dll",
  "wfpDllSha256": "5fca2ab7c256a48c38ed22b68b037dfb6b7f9ce5368fa3435c749e0b0edf2537",
  "singBox": "C:\\Program Files\\SecureTunnel\\engines\\sing-box.exe",
  "singBoxSha256": "3d017d140f8036abbadb1d66da82511a79db26312e46b2df03f19ec89f5cec1f",
  "wireGuard": "C:\\Program Files\\SecureTunnel\\engines\\wireguard.exe",
  "wireGuardSha256": "04c71fb1a555a6ace40d3ae9113c90c4829d7ca1d6c903fd20a8d41a0e2bef94",
  "amneziaHost": "C:\\Program Files\\SecureTunnel\\engines\\SecureTunnel.AwgWorker.exe",
  "amneziaHostSha256": "5fca2ab7c256a48c38ed22b68b037dfb6b7f9ce5368fa3435c749e0b0edf2537",
  "amneziaDll": "C:\\Program Files\\SecureTunnel\\engines\\tunnel.dll",
  "amneziaDllSha256": "5fca2ab7c256a48c38ed22b68b037dfb6b7f9ce5368fa3435c749e0b0edf2537",
  "tunnelDns": "1.1.1.1",
  "monitorSeconds": 20,
  "transitionSeconds": 45
}`

func TestInstallerDocumentIsAccepted(t *testing.T) {
	c, e := ParseConfig([]byte(installerWrittenConfig))
	if e != nil {
		t.Fatalf("the document the installer writes was rejected: %v", e)
	}
	if c.AmneziaHost == "" || c.AmneziaDLL == "" || c.WireGuard == "" || c.SingBox == "" {
		t.Fatal("an engine was dropped while parsing the installer document")
	}
	if c.WfpDLL != `C:\Program Files\SecureTunnel\SecureTunnelWfp.dll` {
		t.Fatalf("path was altered: %q", c.WfpDLL)
	}
}

func TestInstallerDocumentRejectsBrokenVariant(t *testing.T) {
	// The same document with one engine digest blanked must be refused, so a
	// partially written configuration can never enable an unverified engine.
	broken := installerWrittenConfig
	broken = replaceOnce(broken, `"amneziaDllSha256": "5fca2ab7c256a48c38ed22b68b037dfb6b7f9ce5368fa3435c749e0b0edf2537"`,
		`"amneziaDllSha256": ""`)
	if _, e := ParseConfig([]byte(broken)); e == nil {
		t.Fatal("a configuration with an unverified engine was accepted")
	}
}

func replaceOnce(s, old, new string) string {
	for i := 0; i+len(old) <= len(s); i++ {
		if s[i:i+len(old)] == old {
			return s[:i] + new + s[i+len(old):]
		}
	}
	return s
}
