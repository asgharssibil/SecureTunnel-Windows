package main

import (
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows/registry"
	"securetunnel/windows/internal/engine"
	"securetunnel/windows/internal/guard"
	"securetunnel/windows/internal/lifecycle"
	"securetunnel/windows/internal/network"
	"securetunnel/windows/internal/session"
)

// Only LocalSystem and administrators may write the SCM service key.
// A missing initial value uses the installer choice. Other read errors
// must never select the less restrictive policy.
const hostKey = `SYSTEM\CurrentControlSet\Services\SecureTunnelWindows`
const hostValue = "HostLockV1"

func loadLock(initial bool) (bool, error) {
	key, e := registry.OpenKey(registry.LOCAL_MACHINE, hostKey, registry.QUERY_VALUE)
	if e != nil {
		return true, e
	}
	defer key.Close()
	v, kind, e := key.GetIntegerValue(hostValue)
	if errors.Is(e, registry.ErrNotExist) {
		return initial, nil
	}
	if e != nil || kind != registry.DWORD || v > 1 {
		return true, errNative
	}
	return v == 1, nil
}
func saveLock(on bool) error {
	key, e := registry.OpenKey(registry.LOCAL_MACHINE, hostKey, registry.SET_VALUE)
	if e != nil {
		return e
	}
	var v uint32
	if on {
		v = 1
	}
	e = key.SetDWordValue(hostValue, v)
	key.Close()
	if e != nil {
		return e
	}
	if actual, e := loadLock(!on); e != nil || actual != on {
		return errNative
	}
	return nil
}

type previewBackend struct {
	*lifecycle.Manager
	scoped, global, bootstrap *guard.DualScoped
	factory                   *previewFactory
}

func (b *previewBackend) GlobalGuard() bool  { return b.Mode() == lifecycle.Strict }
func (b *previewBackend) RoutePreview() bool { return true }
func (b *previewBackend) SetHostGuard(ctx context.Context, on bool) error {
	b.factory.policy.Lock()
	defer b.factory.policy.Unlock()
	b.factory.mu.Lock()
	b.factory.candidate = session.Plan{}
	b.factory.mu.Unlock()
	return b.ChangeHostPolicy(ctx, on, b.scoped, b.global, saveLock)
}

// Numeric VPN endpoints need no network exception. For names allow only
// the pinned service executable to perform a short HTTPS bootstrap. The
// previous deny policy is restored even on timeout or a bad response.
func (b *previewBackend) lookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	if !b.GlobalGuard() || b.Status().State == lifecycle.Connected {
		return session.SecureLookup(ctx, host)
	}
	addr := netip.MustParseAddrPort("1.1.1.1:443")
	i, e := network.BestInterface(addr.Addr())
	if e != nil {
		return nil, e
	}
	dev, e := guard.Interface(i)
	if e != nil {
		return nil, e
	}
	ep := guard.DualEndpoint{Address: addr, Physical: dev, Transports: guard.TransportTCP}
	var result []netip.Addr
	e = b.WithIdleBootstrap(ctx, func(c context.Context) error {
		return b.bootstrap.WithBootstrap(c, ep, func(verify func(context.Context, netip.AddrPort) error) error {
			if err := verify(c, addr); err != nil {
				return err
			}
			var err error
			result, err = session.SecureLookup(c, host)
			return err
		})
	})
	if e != nil {
		return nil, e
	}
	return result, nil
}

var previewProfiles string

// The installed helper checks the tunnel address, interface and route,
// TLS certificate, DNS and public exit. Never execute data from a profile.
func (f *previewFactory) payload(p session.Plan) engine.Probe {
	var mu sync.Mutex
	var next time.Time
	return func(ctx context.Context, g uint64) error {
		mu.Lock()
		defer mu.Unlock()
		if ctx.Err() != nil || g == 0 {
			return errNative
		}
		if time.Now().Before(next) {
			return nil
		}
		path := filepath.Join(filepath.Dir(f.work), "SecureTunnel.Profiles.exe")
		if engine.VerifyBinary(path, previewProfiles) != nil {
			return errNative
		}
		c, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		cmd := exec.CommandContext(c, path, "host-exit", p.Target().Engine)
		cmd.Dir = filepath.Dir(path)
		raw, e := cmd.Output()
		ip, err := netip.ParseAddr(string(raw))
		if e != nil || err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || c.Err() != nil {
			return errNative
		}
		next = time.Now().Add(12 * time.Second)
		return nil
	}
}
