//go:build windows && amd64

package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"securetunnel/windows/internal/control"
	"securetunnel/windows/internal/engine"
	"securetunnel/windows/internal/guard"
	"securetunnel/windows/internal/lifecycle"
	"securetunnel/windows/internal/network"
	"securetunnel/windows/internal/session"
	"securetunnel/windows/internal/staging"
)

// Protection values reported to the desktop. They describe exactly what this
// build enforces and never claim a system-wide kill switch.
const (
	ProtectionScoped     = "Scoped"
	ProtectionUnverified = "Unverified"
)

// tunnelAdapterName is the adapter each engine creates. The guard and the
// route probe both resolve identity from the live interface, never from a
// name supplied by a profile.
func tunnelAdapterName(engineName string) string {
	switch engineName {
	case "AmneziaWG":
		return "SecureTunnelAWG"
	case "WireGuard":
		return "SecureTunnelWG"
	case "sing-box":
		return "SecureTunnelProxy"
	}
	return ""
}

type backend struct {
	manager *lifecycle.Manager
}

func (b *backend) Status() lifecycle.Status { return b.manager.Status() }
func (b *backend) Switch(ctx context.Context, p lifecycle.Profile) error {
	return b.manager.Switch(ctx, p)
}
func (b *backend) Disconnect(bool) error { return b.manager.Disconnect(false) }
func (b *backend) DisconnectUser() error { return b.manager.Disconnect(false) }
func (b *backend) Shutdown() error       { return b.manager.Disconnect(false) }
func (b *backend) Monitor(ctx context.Context, interval time.Duration) error {
	return b.manager.Monitor(ctx, interval)
}

// Qualification reports the honest capability of this build. Connect is
// allowed because the engines, routes and lifecycle are real; the network
// guard remains executable-scoped, so no system-wide kill switch is claimed.
func (b *backend) Qualification() (bool, string) { return true, ProtectionScoped }

// Service owns every protected resource for the lifetime of the SCM process.
type Service struct {
	cfg     Config
	store   *session.PlanStore
	factory *session.Factory
	guard   *guard.DualScoped
	manager *lifecycle.Manager
	backend *backend
	leases  []*staging.ProtectedRoot
	cleanup []func()
}

// New validates the configuration and opens every protected root. It performs
// no network I/O and starts no engine.
func New(cfg Config) (*Service, error) {
	if e := cfg.validate(); e != nil {
		return nil, e
	}
	s := &Service{cfg: cfg}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()

	// OpenProtectedPlanStore holds its own protected-root lease for the whole
	// lifetime of the registry; a second lease on the same directory would
	// only duplicate the ancestor pins.
	store, e := session.OpenProtectedPlanStore(cfg.PlanRoot)
	if e != nil {
		return nil, errors.New("plan registry unavailable")
	}
	s.store = store

	sessionLease, e := staging.OpenProtectedRoot(cfg.SessionRoot)
	if e != nil {
		return nil, errors.New("protected session root unavailable")
	}
	s.leases = append(s.leases, sessionLease)

	journalLease, e := staging.OpenProtectedRoot(cfg.JournalRoot)
	if e != nil {
		return nil, errors.New("protected journal root unavailable")
	}
	s.leases = append(s.leases, journalLease)

	// The journal is create-only and machine-DPAPI protected. Reading it back
	// restores the exact GUIDs of a policy that a previous process left
	// installed, so the first action after a crash is an exact-key release.
	scope := cfg.GuardTarget
	if scope == "" {
		scope, e = os.Executable()
		if e != nil {
			return nil, errors.New("service identity unavailable")
		}
	}
	journalPath := filepath.Join(journalLease.Path(), "wfp-policy-v2.dpapi")
	var keys guard.DualKeys
	if _, e = os.Lstat(journalPath); os.IsNotExist(e) {
		keys, e = guard.CreateDualJournal(journalPath, scope)
	} else if e == nil {
		keys, e = guard.ReadDualJournal(journalPath, scope)
	}
	if e != nil {
		return nil, errors.New("guard journal unavailable")
	}

	bins := session.Binaries{
		AWGHost: cfg.AmneziaHost, AWGHostSHA: cfg.AmneziaHostSHA,
		AWGDLL: cfg.AmneziaDLL, AWGDLLSHA: cfg.AmneziaDLLSHA,
		WireGuard: cfg.WireGuard, WireGuardSHA: cfg.WireGuardSHA,
		SingBox: cfg.SingBox, SingBoxSHA: cfg.SingBoxSHA,
	}

	// The endpoint resolver reads the immutable numeric endpoint that the
	// provisioning bootstrap already stored. It performs no network I/O while
	// the guard is holding.
	ep := func(_ context.Context, p lifecycle.Profile) (*guard.DualEndpoint, error) {
		plan, e := s.factory.Plan(p)
		if e != nil {
			return nil, e
		}
		addr := plan.Endpoint()
		if !addr.IsValid() || addr.Port() == 0 {
			return nil, errors.New("plan endpoint unavailable")
		}
		index, e := network.BestInterface(addr.Addr())
		if e != nil {
			return nil, e
		}
		physical, e := guard.Interface(index)
		if e != nil {
			return nil, e
		}
		var transports uint32
		tcp, udp := plan.Transport()
		if tcp {
			transports |= guard.TransportTCP
		}
		if udp {
			transports |= guard.TransportUDP
		}
		if transports == 0 {
			return nil, errors.New("plan transport unavailable")
		}
		return &guard.DualEndpoint{Address: addr, Transports: transports, Physical: physical}, nil
	}
	tun := func(_ context.Context, p lifecycle.Profile) (guard.Identity, error) {
		name := tunnelAdapterName(p.Engine)
		if name == "" {
			return guard.Identity{}, errors.New("unknown engine")
		}
		ifi, e := net.InterfaceByName(name)
		if e != nil || ifi.Flags&net.FlagUp == 0 {
			return guard.Identity{}, errors.New("tunnel interface unavailable")
		}
		return guard.Interface(uint32(ifi.Index))
	}
	g, e := guard.NewDualScoped(cfg.WfpDLL, cfg.WfpDLLSHA, scope, keys, ep, tun)
	if e != nil {
		return nil, e
	}
	s.guard = g
	// Clear anything a crashed predecessor left behind before serving.
	if e = g.Release(context.Background()); e != nil {
		return nil, errors.New("stale guard policy could not be removed")
	}

	failure := func(generation uint64) {
		// Must never block the engine's exit observer.
		go s.manager.ReportFailure(generation)
	}
	factory, e := session.NewStoreFactory(bins, sessionLease.Path(), store, routeProbe, nil, failure)
	if e != nil {
		return nil, e
	}
	s.factory = factory

	manager, e := lifecycle.New(g, factory, time.Duration(cfg.TransitionSeconds)*time.Second)
	if e != nil {
		return nil, e
	}
	s.manager = manager
	s.backend = &backend{manager: manager}
	ok = true
	return s, nil
}

// routeProbe confirms that the engine actually created its adapter and that
// the operating system now routes default traffic through it. A running
// process alone is never treated as a connected tunnel.
func routeProbe(plan session.Plan) engine.Probe {
	engineName := plan.Target().Engine
	name := tunnelAdapterName(engineName)
	fullTunnel := plan.FullTunnel()
	return func(ctx context.Context, generation uint64) error {
		if generation == 0 || name == "" {
			return errors.New("invalid route probe")
		}
		if e := ctx.Err(); e != nil {
			return e
		}
		ifi, e := net.InterfaceByName(name)
		if e != nil || ifi.Flags&net.FlagUp == 0 {
			return errors.New("tunnel interface unavailable")
		}
		addrs, e := ifi.Addrs()
		if e != nil || len(addrs) == 0 {
			return errors.New("tunnel interface has no address")
		}
		// A full-tunnel plan must own the default route. A deliberately split
		// WireGuard plan only has to bring its adapter up; requiring the
		// default route there would reject a configuration that is correct.
		if !fullTunnel {
			return nil
		}
		index, e := network.BestInterface(netip.MustParseAddr("1.1.1.1"))
		if e != nil || index != uint32(ifi.Index) {
			return errors.New("default route does not use the tunnel")
		}
		return nil
	}
}

// Lookup is the trusted registry used by the command dispatcher.
func (s *Service) Lookup(id string) (lifecycle.Profile, error) { return s.factory.Lookup(id) }

// Provision is the trusted candidate compiler used by the provision pipe.
func (s *Service) Provision() (control.ProvisionHandler, error) {
	dns, e := netip.ParseAddr(s.cfg.TunnelDNS)
	if e != nil {
		return nil, e
	}
	bootstrap, e := session.NewEndpointBootstrap(dns, systemLookup)
	if e != nil {
		return nil, e
	}
	return session.Provision(bootstrap, s.store.Store), nil
}

// systemLookup is the explicitly trusted service resolver. It runs only while
// provisioning, before any guard hold, and returns at most 32 unicast
// addresses. It never accepts a resolver, port or query type from IPC.
func systemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	answers, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if e != nil {
		return nil, e
	}
	if len(answers) > 32 {
		answers = answers[:32]
	}
	return answers, nil
}

// Run serves the authenticated command and provisioning pipes until ctx ends.
func (s *Service) Run(ctx context.Context) error {
	commands, e := control.Listen(control.PipeName, s.cfg.UserSID)
	if e != nil {
		return e
	}
	provision, e := s.Provision()
	if e != nil {
		commands.Close()
		return e
	}
	provisionListener, e := control.Listen(control.ProvisionPipeName, s.cfg.UserSID)
	if e != nil {
		commands.Close()
		return e
	}
	provDone := make(chan error, 1)
	go func() {
		provDone <- control.ServeProvisionWithStatus(ctx, provisionListener, s.cfg.UserSID, provision, s.StatusResponse)
	}()
	interval := time.Duration(s.cfg.MonitorSeconds) * time.Second
	e = control.RunSessionHost(ctx, commands, s.cfg.UserSID, s.backend, s.Lookup, interval, 30*time.Second)
	select {
	case <-provDone:
	default:
	}
	return e
}

// StatusResponse is shared by the command and provisioning transports so both
// report the same honest state.
func (s *Service) StatusResponse() control.Response {
	st := s.manager.Status()
	can, protection := s.backend.Qualification()
	return control.Response{
		Version:    control.Version,
		State:      string(st.State),
		Protection: protection,
		CanConnect: can,
		Generation: st.Generation,
		ErrorCode:  st.ErrorCode,
	}
}

// Close releases protected leases. It never deletes policy that might still
// be installed; the journal remains for exact-key recovery.
func (s *Service) Close() {
	if s.store != nil {
		s.store.Close()
		s.store = nil
	}
	for _, c := range s.cleanup {
		c()
	}
	s.cleanup = nil
	for i := len(s.leases) - 1; i >= 0; i-- {
		s.leases[i].Close()
	}
	s.leases = nil
}

func (s *Service) String() string { return fmt.Sprintf("SecureTunnel service (%s)", s.cfg.PlanRoot) }
