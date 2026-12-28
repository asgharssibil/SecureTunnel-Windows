//go:build windows && amd64

package main

import (
    "context"
    "errors"
    "net"
    "net/netip"
    "os"
    "path/filepath"
    "strings"
    "sync"
    "time"

    "golang.org/x/sys/windows/svc"
    "securetunnel/windows/internal/control"
    "securetunnel/windows/internal/network"
    "securetunnel/windows/internal/engine"
    "securetunnel/windows/internal/guard"
    "securetunnel/windows/internal/lifecycle"
    "securetunnel/windows/internal/session"
    "securetunnel/windows/internal/staging"
)

// Populated by the Windows build from its verified runtime payload. No
// imported profile can select an executable, DLL, path or expected digest.
var previewWFP, previewAWG, previewTunnel, previewWintun, previewSing, previewWG string
var errNative = errors.New("native preview unavailable")

func previewFiles(exe string) (session.Binaries, string) {
    dir := filepath.Dir(exe)
    return session.Binaries{
        AWGHost: filepath.Join(dir, "SecureTunnel.AWG.exe"), AWGHostSHA: previewAWG,
        AWGDLL: filepath.Join(dir, "tunnel.dll"), AWGDLLSHA: previewTunnel,
        SingBox: filepath.Join(dir, "sing-box.exe"), SingBoxSHA: previewSing,
        WireGuard: filepath.Join(filepath.Dir(dir), "WireGuard", "wireguard.exe"), WireGuardSHA: previewWG,
    }, filepath.Join(dir, "SecureTunnel.Wfp.dll")
}

func previewPaths(exe string) (string, string) {
    root := filepath.Dir(exe)
    return filepath.Join(root, "WorkerSessions"), filepath.Join(root, "PolicyJournal")
}

func preparePreview(exe string) error {
    if noOwnedServices() != nil { return errNative }
    b, dll := previewFiles(exe)
    for path, digest := range map[string]string{
        dll: previewWFP, b.AWGHost: previewAWG, b.AWGDLL: previewTunnel, b.SingBox: previewSing,
        filepath.Join(filepath.Dir(exe), "wintun.dll"): previewWintun,
    } {
        if engine.VerifyBinary(path,digest) != nil { return errNative }
    }
    work, journal := previewPaths(exe)
    lease, err := staging.CreateProtectedRoot(work)
    if err != nil { return err }
    lease.Close()
    dir, err := staging.CreateProtectedRoot(journal)
    if err != nil { _ = os.Remove(work); return err }
    _, err = guard.CreateDualJournal(filepath.Join(journal, "wfp-policy-v2.dpapi"), exe)
    dir.Close()
    if err != nil { _ = os.Remove(journal); _ = os.Remove(work) }
    return err
}

// Called only after the installed service was retired. Do not remove any
// other service, unknown file, or unrelated firewall policy.
func retirePreview(exe string) error {
    work, journal := previewPaths(exe)
    _, e1 := os.Lstat(work)
    _, e2 := os.Lstat(journal)
    if os.IsNotExist(e1) && os.IsNotExist(e2) { return nil }
    if noOwnedServices() != nil { return errNative }
    if e1 == nil {
        lease, err := staging.OpenProtectedRoot(work)
        if err != nil { return err }
        entries, err := os.ReadDir(work)
        lease.Close()
        if err != nil || len(entries) != 0 { return errNative }
    } else if !os.IsNotExist(e1) { return e1 }
    if e2 == nil {
        lease, err := staging.OpenProtectedRoot(journal)
        if err != nil { return err }
        path := filepath.Join(journal, "wfp-policy-v2.dpapi")
        _, dll := previewFiles(exe)
        relay,e:=guard.OpenRelay(filepath.Dir(exe),previewWFP,nil)
        if e!=nil||relay.Release(context.Background())!=nil{lease.Close();return errNative}
        // V3 removal covers the V2 subset too. Never discard the journal until readback.
        g,e:=guard.OpenGlobal(dll,previewWFP,exe,path,exe,
            func(context.Context,lifecycle.Profile)(*guard.DualEndpoint,error){return nil,errNative},previewTunnelIdentity)
        err=e
        if err==nil {err=g.Release(context.Background())}
        if err == nil { err = os.Remove(path) }
        lease.Close()
        if err != nil { return err }
        if err = os.Remove(journal); err != nil { return err }
    } else if !os.IsNotExist(e2) { return e2 }
    if e1 == nil { return os.Remove(work) }
    return nil
}

// One in-memory candidate at a time. Lookup freezes that exact plan for
// the dispatcher. Active workers own their own immutable copy.
type previewFactory struct {
    mu sync.Mutex
    candidate, selected session.Plan
    binaries session.Binaries
    work string
    manager *lifecycle.Manager
    policy sync.Mutex
}

func (f *previewFactory) stage(ctx context.Context, p session.Plan) error {
    if ctx.Err()!=nil { return errNative }
    if f.manager.Mode()==lifecycle.Strict {
        var e error
        p,e=p.LockedWindows()
        if e!=nil {return errNative}
    }
    if previewProbe(p)==nil { return errNative }
    if p.Target().Engine=="WireGuard" && engine.VerifyBinary(f.binaries.WireGuard,previewWG)!=nil { return errNative }
    f.mu.Lock()
    defer f.mu.Unlock()
    f.candidate=p
    return nil
}
func (f *previewFactory) lookup(id string) (lifecycle.Profile,error) {
    f.mu.Lock()
    defer f.mu.Unlock()
    if id=="" || f.candidate.Target().ID!=id { return lifecycle.Profile{},errNative }
    f.selected=f.candidate
    f.candidate=session.Plan{}
    return f.selected.Target(),nil
}
func (f *previewFactory) worker(p lifecycle.Profile) (*session.Factory,error) {
    f.mu.Lock()
    defer f.mu.Unlock()
    if p.ID=="" || f.selected.Target()!=p { return nil,errNative }
    if f.manager.Mode()==lifecycle.Strict {
        return session.NewDataVerifiedFactory(f.binaries,f.work,[]session.Plan{f.selected},previewProbe,f.payload,
            func(g uint64){ go f.manager.ReportFailure(g) })
    }
    return session.NewFactory(f.binaries,f.work,[]session.Plan{f.selected},previewProbe,
        func(g uint64){ go f.manager.ReportFailure(g) })
}
func (f *previewFactory) Validate(ctx context.Context,p lifecycle.Profile) error {
    w,err:=f.worker(p)
    if err!=nil { return err }
    if engine.VerifyBinary(filepath.Join(filepath.Dir(f.work),"wintun.dll"),previewWintun)!=nil { return errNative }
    return w.Validate(ctx,p)
}
func (f *previewFactory) New(p lifecycle.Profile) (lifecycle.Engine,error) {
    w,err:=f.worker(p)
    if err!=nil { return nil,err }
    return w.New(p)
}

// Route checks perform no web request. Only the lab path with an approved
// remote challenge can attest a payload transfer. Never report that here.
func previewProbe(p session.Plan) engine.Probe {
    targets:=p.PreviewRouteTargets()
    probe,err:=session.NewTunnelRouteProbe(targets)
    if err!=nil { return nil }
    return probe(p)
}
func previewTunnelIdentity(ctx context.Context,p lifecycle.Profile) (guard.Identity,error) {
    name:=map[string]string{"WireGuard":"SecureTunnelWG","AmneziaWG":"SecureTunnelAWG","sing-box":"SecureTunnelProxy"}[p.Engine]
    n,err:=net.InterfaceByName(name)
    if ctx.Err()!=nil || err!=nil || n.Flags&net.FlagUp==0 { return guard.Identity{},errNative }
    return guard.Interface(uint32(n.Index))
}

func(f *previewFactory) endpoint(ctx context.Context,p lifecycle.Profile)(*guard.DualEndpoint,error){
 f.mu.Lock();defer f.mu.Unlock()
 plan:=f.selected
 if ctx.Err()!=nil||p.Engine!="sing-box"||plan.Target()!=p{return nil,errNative}
 addr:=plan.Endpoint()
 index,e:=network.BestInterface(addr.Addr());if e!=nil{return nil,e}
 dev,e:=guard.Interface(index);if e!=nil{return nil,e}
 tcp,udp:=plan.Transport()
 var mask uint32
 if tcp{mask|=guard.TransportTCP};if udp{mask|=guard.TransportUDP}
 return &guard.DualEndpoint{Address:addr,Physical:dev,Transports:mask},nil
}
func (s service) executePreview(requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool,uint32) {
    status<-svc.Status{State:svc.StartPending,WaitHint:30000}
    exe,err:=previewExecutable()
    if err!=nil { return true,40 }
    work,journal:=previewPaths(exe)
    workers,err:=staging.OpenProtectedRoot(work)
    if err!=nil { return true,41 }
    defer workers.Close()
    records,err:=staging.OpenProtectedRoot(journal)
    if err!=nil { return true,42 }
    defer records.Close()
    ctx,cancel:=context.WithCancel(context.Background())
    defer cancel()
    b,dll:=previewFiles(exe)
    f:=&previewFactory{binaries:b,work:work}
    path:=filepath.Join(journal,"wfp-policy-v2.dpapi")
    keys,err:=guard.ReadDualJournal(path,exe)
    if err!=nil{return true,43}
    backend:=&previewBackend{factory:f}
    backend.global,err=guard.OpenGlobal(dll,previewWFP,exe,path,b.SingBox,f.endpoint,previewTunnelIdentity)
    if err!=nil{return true,43}
    backend.bootstrap,err=guard.OpenGlobal(dll,previewWFP,exe,path,exe,f.endpoint,previewTunnelIdentity)
    if err!=nil{return true,43}
    backend.scoped,err=guard.NewDualScoped(dll,previewWFP,exe,keys,
        func(context.Context,lifecycle.Profile)(*guard.DualEndpoint,error){return nil,nil},previewTunnelIdentity)
    if err!=nil{return true,43}
    locked,readErr:=loadLock(s.globalGuard)
    mode,g:=lifecycle.Smart,backend.scoped
    if locked||readErr!=nil { mode,g=lifecycle.Strict,backend.global }
    if g.Hold(ctx,lifecycle.Profile{})!=nil {return true,43}
    if readErr==nil && saveLock(locked)!=nil {return true,43}
    bounded,done:=context.WithTimeout(ctx,18*time.Second)
    err=session.RecoverNativeSessions(bounded,work,b)
    done()
    if err!=nil || (mode!=lifecycle.Strict && g.Release(ctx)!=nil) { return true,44 }
    f.manager,err=lifecycle.NewWithMode(ctx,g,f,20*time.Second,mode)
    if err!=nil { return true,45 }
    backend.Manager=f.manager
    // Endpoint lookup is restricted to fixed-address HTTPS.
    bootstrap,err:=session.NewEndpointBootstrap(netip.MustParseAddr("1.1.1.1"),backend.lookupHost)
    if err!=nil { return true,46 }
    stage:=session.Provision(bootstrap,f.stage)
    commands,err:=control.Listen(control.PipeName,s.userSID)
    if err!=nil { return true,47 }
    defer commands.Close()
    provision,err:=control.Listen(control.ProvisionPipeName,s.userSID)
    if err!=nil { return true,48 }
    defer provision.Close()
    results:=make(chan error,2)
    go func(){ results<-control.ServeProvision(ctx,provision,s.userSID,func(ctx context.Context,r control.ProvisionRequest)error{
        if len(r.Original)>65536 || strings.Contains(strings.ReplaceAll(r.Original,"\r\n","\n"),"\r") { return errNative }
        f.policy.Lock();defer f.policy.Unlock()
        return stage(ctx,r)
    }) }()
    go func(){ results<-control.RunSessionHost(ctx,commands,s.userSID,backend,f.lookup,2*time.Second,2*time.Minute) }()
    ready:=svc.Status{State:svc.Running,Accepts:svc.AcceptStop|svc.AcceptShutdown}
    status<-ready
    left:=2
    var code uint32
run:
    for {
        select {
        case <-results: left--; code=49; break run
        case req,ok:=<-requests:
            if !ok || req.Cmd==svc.Stop || req.Cmd==svc.Shutdown { break run }
            if req.Cmd==svc.Interrogate { status<-ready }
        }
    }
    cancel()
    tick:=time.NewTicker(4*time.Second)
    defer tick.Stop()
    deadline:=time.After(125*time.Second)
    for n:=uint32(1);left>0;n++ {
        status<-svc.Status{State:svc.StopPending,WaitHint:15000,CheckPoint:n}
        select {
        case err:=<-results: left--; if err!=nil { code=50 }
        case <-deadline: return true,51
        case <-tick.C:
        }
    }
    if !backend.GlobalGuard() && code==0 && backend.scoped.Release(context.Background())!=nil { code=52 }
    return code!=0,code
}
