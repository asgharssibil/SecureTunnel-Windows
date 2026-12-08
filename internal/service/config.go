// Package service composes the production Windows service: protected plan
// storage, endpoint bootstrap, native engine factory, network guard, the
// serialized lifecycle manager and the authenticated command transport.
//
// The composition root is installer-driven. Every path and every engine hash
// comes from a file written by the installer into a SYSTEM/Administrators
// protected directory; none of them is accepted from IPC, argv of the GUI, or
// a profile.
package service

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
)

const configVersion = 1

// Config is the installer-provisioned service configuration.
type Config struct {
	Version int    `json:"version"`
	UserSID string `json:"userSid"`

	// Protected installer-owned directories.
	PlanRoot    string `json:"planRoot"`
	SessionRoot string `json:"sessionRoot"`
	JournalRoot string `json:"journalRoot"`

	// Native WFP policy library and its expected SHA-256.
	WfpDLL      string `json:"wfpDll"`
	WfpDLLSHA   string `json:"wfpDllSha256"`
	GuardTarget string `json:"guardTarget,omitempty"`

	// Pinned engine binaries and their expected SHA-256 digests. An engine
	// that is not provisioned stays unavailable; the service never falls
	// back to a different executable.
	SingBox        string `json:"singBox,omitempty"`
	SingBoxSHA     string `json:"singBoxSha256,omitempty"`
	WireGuard      string `json:"wireGuard,omitempty"`
	WireGuardSHA   string `json:"wireGuardSha256,omitempty"`
	AmneziaHost    string `json:"amneziaHost,omitempty"`
	AmneziaHostSHA string `json:"amneziaHostSha256,omitempty"`
	AmneziaDLL     string `json:"amneziaDll,omitempty"`
	AmneziaDLLSHA  string `json:"amneziaDllSha256,omitempty"`

	// Tunnel DNS handed to the proxy compiler. It is never taken from a link.
	TunnelDNS string `json:"tunnelDns"`

	MonitorSeconds    int `json:"monitorSeconds,omitempty"`
	TransitionSeconds int `json:"transitionSeconds,omitempty"`
}

func absClean(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.HasPrefix(p, `\\`) && len(p) > 3
}

func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32
}

func (c Config) validate() error {
	bad := errors.New("invalid service configuration")
	if c.Version != configVersion {
		return bad
	}
	if len(c.UserSID) < 9 || !strings.HasPrefix(c.UserSID, "S-1-") {
		return bad
	}
	for _, p := range []string{c.PlanRoot, c.SessionRoot, c.JournalRoot, c.WfpDLL} {
		if !absClean(p) {
			return bad
		}
	}
	// Distinct protected roots: the plan registry, staged session files and
	// the WFP journal must never be the same directory.
	if c.PlanRoot == c.SessionRoot || c.PlanRoot == c.JournalRoot || c.SessionRoot == c.JournalRoot {
		return bad
	}
	if !validDigest(c.WfpDLLSHA) {
		return bad
	}
	if c.GuardTarget != "" && !absClean(c.GuardTarget) {
		return bad
	}
	if _, e := netip.ParseAddr(c.TunnelDNS); e != nil {
		return bad
	}
	// Every provisioned engine must carry a digest; a binary without a
	// digest is a configuration error, not an implicit trust decision.
	type bin struct{ path, digest string }
	for _, b := range []bin{
		{c.SingBox, c.SingBoxSHA}, {c.WireGuard, c.WireGuardSHA},
		{c.AmneziaHost, c.AmneziaHostSHA}, {c.AmneziaDLL, c.AmneziaDLLSHA},
	} {
		if (b.path == "") != (b.digest == "") {
			return bad
		}
		if b.path != "" && (!absClean(b.path) || !validDigest(b.digest)) {
			return bad
		}
	}
	if (c.AmneziaHost == "") != (c.AmneziaDLL == "") {
		return bad
	}
	// RunSessionHost rejects an interval outside 250 ms .. 1 minute, so a
	// configuration that exceeded it would make the service fail to start
	// instead of merely polling more slowly.
	if c.MonitorSeconds < 0 || c.MonitorSeconds > 60 {
		return bad
	}
	if c.TransitionSeconds < 0 || c.TransitionSeconds > 300 {
		return bad
	}
	return nil
}

// decodeStrict reads exactly one bounded JSON document and rejects unknown
// fields, so an older service can never silently ignore a newer security
// setting written by a newer installer. It performs no platform-dependent
// validation, which keeps the JSON contract testable on any OS.
func decodeStrict(b []byte) (Config, error) {
	var c Config
	bad := errors.New("invalid service configuration")
	if len(b) == 0 || len(b) > 64*1024 {
		return c, bad
	}
	if dup, e := duplicateTopLevelKey(b); e != nil || dup {
		return Config{}, bad
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		return Config{}, bad
	}
	return c, nil
}

// duplicateTopLevelKey rejects an object that names the same setting twice.
// encoding/json silently keeps the last value, which would let a document that
// appears to set one tunnelDns value actually set another.
func duplicateTopLevelKey(b []byte) (bool, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	tok, e := d.Token()
	if e != nil {
		return false, e
	}
	if tok != json.Delim('{') {
		return false, errors.New("not a JSON object")
	}
	seen := map[string]bool{}
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return false, e
		}
		name, ok := key.(string)
		if !ok {
			return false, errors.New("invalid key")
		}
		if seen[name] {
			return true, nil
		}
		seen[name] = true
		var value json.RawMessage
		if e = d.Decode(&value); e != nil {
			return false, e
		}
	}
	return false, nil
}

// ParseConfig decodes the installer document and applies the Windows rules.
func ParseConfig(b []byte) (Config, error) {
	c, e := decodeStrict(b)
	if e != nil {
		return Config{}, e
	}
	if e := c.validate(); e != nil {
		return Config{}, e
	}
	if c.MonitorSeconds == 0 {
		c.MonitorSeconds = 20
	}
	if c.TransitionSeconds == 0 {
		c.TransitionSeconds = 45
	}
	return c, nil
}
