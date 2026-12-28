package guard

import (
	"context"
	"path/filepath"
	"securetunnel/windows/internal/lifecycle"
)

// Use a disjoint filter namespace for the VM relay. Neither the global
// switch nor its recovery path owns these keys. A stale policy can only
// restrict the dedicated executable until the next session or uninstall.
func OpenRelay(root, digest string, resolve ResolveDualEndpoint) (*DualScoped, error) {
	keys, e := ReadDualJournal(filepath.Join(root, "PolicyJournal", "wfp-policy-v2.dpapi"), filepath.Join(root, "SecureTunnel.Service.exe"))
	if e != nil {
		return nil, e
	}
	for i := range keys {
		keys[i].Data1 ^= 0x524c5901
	}
	neverTunnel := func(context.Context, lifecycle.Profile) (Identity, error) { return Identity{}, context.Canceled }
	if resolve == nil {
		resolve = func(context.Context, lifecycle.Profile) (*DualEndpoint, error) { return nil, context.Canceled }
	}
	return NewDualScoped(filepath.Join(root, "SecureTunnel.Wfp.dll"), digest, filepath.Join(root, "SecureTunnel.Relay.exe"), keys, resolve, neverTunnel)
}
func (g *DualScoped) VerifyRelay(ctx context.Context, p lifecycle.Profile) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if p.ID == "" || p != g.held || g.heldEndpoint == nil || g.committedTunnel != nil || ctx.Err() != nil {
		return context.Canceled
	}
	return g.call(g.verify, g.heldEndpoint, nil)
}
