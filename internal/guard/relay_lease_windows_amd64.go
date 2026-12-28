package guard

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"securetunnel/windows/internal/engine"
	"securetunnel/windows/internal/lifecycle"
)

// LeaseRelay permits only the private VM transport on an otherwise locked
// host. A nil LAN selects the fixed HTTPS bootstrap. The process owns the
// dynamic BFE handle. No change to the desired host mode is possible here.
func LeaseRelay(ctx context.Context, root, digest string, ep DualEndpoint, lan *Identity, probe int) (func(), error) {
	bad := errors.New("locked guest transport unavailable")
	key, e := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\SecureTunnelWindows`, registry.QUERY_VALUE)
	if e != nil {
		return nil, bad
	}
	v, kind, e := key.GetIntegerValue("HostLockV1")
	key.Close()
	if e != nil || kind != registry.DWORD || v > 1 || ctx.Err() != nil {
		return nil, bad
	}
	if v == 0 {
		return func() {}, nil
	}
	if lan == nil && ep.Address != netip.MustParseAddrPort("1.1.1.1:443") {
		return nil, bad
	}
	dll := filepath.Join(root, "SecureTunnel.Wfp.dll")
	service := filepath.Join(root, "SecureTunnel.Service.exe")
	worker := filepath.Join(root, "SecureTunnel.Relay.exe")
	g, e := OpenGlobal(dll, digest, service, filepath.Join(root, "PolicyJournal", "wfp-policy-v2.dpapi"), worker, nilEndpoint, nilInterface)
	if e != nil || g.VerifyHold(ctx) != nil || engine.VerifyBinary(dll, digest) != nil {
		return nil, bad
	}
	proc := windows.NewLazySystemDLL(dll).NewProc("STLeaseRelayV1")
	if proc.Find() != nil {
		return nil, bad
	}
	helper, e := windows.UTF16PtrFromString(filepath.Join(root, "SecureTunnel.Profiles.exe"))
	if e != nil {
		return nil, bad
	}
	addr, e := windows.UTF16PtrFromString(ep.Address.Addr().String())
	if e != nil {
		return nil, bad
	}
	var handle windows.Handle
	rc, _, _ := syscall.SyscallN(proc.Addr(), uintptr(unsafe.Pointer(&g.keys)), uintptr(unsafe.Pointer(helper)), uintptr(unsafe.Pointer(g.scope)), uintptr(unsafe.Pointer(addr)), uintptr(ep.Address.Port()), uintptr(ep.Transports), uintptr(unsafe.Pointer(&ep.Physical)), uintptr(unsafe.Pointer(lan)), uintptr(probe), uintptr(unsafe.Pointer(&handle)))
	runtime.KeepAlive(g)
	runtime.KeepAlive(lan)
	runtime.KeepAlive(helper)
	runtime.KeepAlive(addr)
	runtime.KeepAlive(ep)
	if rc != 0 || handle == 0 {
		return nil, bad
	}
	closeLease := func() { windows.NewLazySystemDLL("fwpuclnt.dll").NewProc("FwpmEngineClose0").Call(uintptr(handle)) }
	if g.VerifyHold(ctx) != nil {
		closeLease()
		return nil, bad
	}
	return closeLease, nil
}
func nilEndpoint(context.Context, lifecycle.Profile) (*DualEndpoint, error) {
	return nil, context.Canceled
}
func nilInterface(context.Context, lifecycle.Profile) (Identity, error) {
	return Identity{}, context.Canceled
}
