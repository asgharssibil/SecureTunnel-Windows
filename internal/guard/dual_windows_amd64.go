//go:build windows && amd64

package guard
import(
 "context"
 "crypto/rand"
 "errors"
 "fmt"
 "net/netip"
 "path/filepath"
 "runtime"
 "sync"
 "syscall"
 "unsafe"
 "golang.org/x/sys/windows"
 "securetunnel/windows/internal/engine"
 "securetunnel/windows/internal/lifecycle"
)
// V2 deliberately remains executable-scoped. Separate keys prevent V1
// recovery from inadvertently leaving V2 permits installed.
type DualKeys [9]windows.GUID
const(TransportTCP uint32=1;TransportUDP uint32=2)
type DualEndpoint struct{Address netip.AddrPort;Transports uint32;Physical Identity}
type ResolveDualEndpoint func(context.Context,lifecycle.Profile)(*DualEndpoint,error)
type DualScoped struct{
 keys DualKeys
 scope *uint16
 scopePath string
 apply,verify,remove,absent uintptr
 endpoints ResolveDualEndpoint
 tunnel ResolveTunnel
 mu sync.Mutex
 held lifecycle.Profile
 heldEndpoint *DualEndpoint
 committed lifecycle.Profile
 committedEndpoint *DualEndpoint
 committedTunnel *Identity
}
func NewDualKeys()(DualKeys,error){
 var k DualKeys
 for i:=range k{
  b:=unsafe.Slice((*byte)(unsafe.Pointer(&k[i])),16)
  if _,e:=rand.Read(b);e!=nil{return DualKeys{},e}
  k[i].Data3=(k[i].Data3&0x0fff)|0x4000
  k[i].Data4[0]=(k[i].Data4[0]&0x3f)|0x80
 }
 return k,nil
}
func NewDualScoped(path,digest,scope string,keys DualKeys,ep ResolveDualEndpoint,tun ResolveTunnel)(*DualScoped,error){
 return loadPolicy(path,digest,scope,keys,ep,tun,false)
}
func loadPolicy(path,digest,scope string,keys DualKeys,ep ResolveDualEndpoint,tun ResolveTunnel,global bool)(*DualScoped,error){
 if ep==nil||tun==nil||!filepath.IsAbs(scope)||filepath.Clean(scope)!=scope{return nil,errors.New("invalid scoped guard construction")}
 for i,v:=range keys{if v==(windows.GUID{}){return nil,errors.New("invalid guard keys")};for j:=0;j<i;j++{if keys[j]==v{return nil,errors.New("duplicate guard keys")}}}
 if unsafe.Sizeof(keys)!=144||unsafe.Sizeof(Identity{})!=24{return nil,errors.New("unexpected guard ABI")}
 if e:=engine.VerifyBinary(path,digest);e!=nil{return nil,e}
 dll,e:=syscall.UTF16PtrFromString(path);if e!=nil{return nil,e}
 name,e:=syscall.UTF16PtrFromString(scope);if e!=nil{return nil,e}
 // Trusted installation directory and signed manifests are required before
 // production usage. The development test supplies a CI-built binary hash.
 load:=windows.NewLazySystemDLL("kernel32.dll").NewProc("LoadLibraryExW")
 h,_,_:=load.Call(uintptr(unsafe.Pointer(dll)),0,0x100|0x800);runtime.KeepAlive(dll)
 if h==0{return nil,errors.New("native WFP library unavailable")}
 get:=func(n string)(uintptr,error){return syscall.GetProcAddress(syscall.Handle(h),n)}
 suffix:="ScopedV2";absence:="STVerifyScopedAbsentV2"
 if global {suffix="GlobalV3";absence="STVerifyGlobalAbsentV3"}
 apply,e:=get("STApply"+suffix);if e!=nil{return nil,e}
 verify,e:=get("STVerify"+suffix);if e!=nil{return nil,e}
 remove,e:=get("STRemove"+suffix);if e!=nil{return nil,e}
 absent,e:=get(absence);if e!=nil{return nil,e}
 // Leave the DLL resident for this process. No concurrent unload is allowed.
 return &DualScoped{keys:keys,scope:name,scopePath:scope,apply:apply,verify:verify,remove:remove,absent:absent,endpoints:ep,tunnel:tun},nil
}
func(g *DualScoped)call(proc uintptr,ep *DualEndpoint,tunnel *Identity)error{
 var ip *uint16;var port,protocol uintptr;var physical *Identity
 if ep!=nil{
  a:=ep.Address.Addr()
  if !a.IsValid()||a.IsUnspecified()||a.IsMulticast()||a.Is4In6()||a.Zone()!=""||ep.Address.Port()==0||(ep.Transports<1||ep.Transports>3){return errors.New("invalid guard endpoint")}
  var e error;ip,e=syscall.UTF16PtrFromString(a.String());if e!=nil{return e}
  port=uintptr(ep.Address.Port());protocol=uintptr(ep.Transports);physical=&ep.Physical
 }
 v,_,_:=syscall.SyscallN(proc,uintptr(unsafe.Pointer(&g.keys)),uintptr(unsafe.Pointer(g.scope)),uintptr(unsafe.Pointer(ip)),port,protocol,uintptr(unsafe.Pointer(physical)),uintptr(unsafe.Pointer(tunnel)))
 runtime.KeepAlive(g);runtime.KeepAlive(ip);runtime.KeepAlive(ep);runtime.KeepAlive(tunnel)
 if v!=0{return fmt.Errorf("native scoped WFP operation failed (0x%08x)",uint32(v))}
 return nil
}
func(g *DualScoped)applyChecked(ep *DualEndpoint,tunnel *Identity)error{
 if e:=g.call(g.apply,ep,tunnel);e!=nil{return e}
 if e:=g.call(g.verify,ep,tunnel);e!=nil{
  // Fail closed within the executable scope if readback is not confirmed.
  _=g.call(g.apply,nil,nil)
  return e
 }
 return nil
}
func(g *DualScoped)Hold(ctx context.Context,p lifecycle.Profile)error{
 g.mu.Lock();defer g.mu.Unlock()
 if e:=ctx.Err();e!=nil{return e}
 g.held=lifecycle.Profile{};g.heldEndpoint=nil
 g.committed=lifecycle.Profile{};g.committedEndpoint=nil;g.committedTunnel=nil
 // Block both address families before resolving any exception. Resolver is
 // required to be local/cached and must not perform unguarded DNS or network.
 if e:=g.applyChecked(nil,nil);e!=nil{return e}
 if p.ID==""{return nil}
 ep,e:=g.endpoints(ctx,p);if e!=nil{return e}
 if e=ctx.Err();e!=nil{return e}
 if ep!=nil{
  if e=g.applyChecked(ep,nil);e!=nil{return e}
  copy:=*ep;g.heldEndpoint=&copy
 }
 g.held=p;return nil
}
func(g *DualScoped)Commit(ctx context.Context,p lifecycle.Profile)error{
 g.mu.Lock();defer g.mu.Unlock()
 if e:=ctx.Err();e!=nil{return e}
 // Commit the exact physical endpoint captured after retiring the old
 // engine. Never derive a physical exception from the new TUN routes.
 if p.ID==""||g.held!=p{return errors.New("no matching scoped transition hold")}
 ep:=g.heldEndpoint
 if e:=g.call(g.verify,ep,nil);e!=nil{return e}
 tun,e:=g.tunnel(ctx,p);if e!=nil{return e}
 if e=ctx.Err();e!=nil{return e}
 if e=g.applyChecked(ep,&tun);e!=nil{return e}
 g.committed=p
 if ep!=nil{copy:=*ep;g.committedEndpoint=&copy}else{g.committedEndpoint=nil}
 g.committedTunnel=&tun
 return nil
}
// Readback uses the exact values captured at commit, not a resolver's
// potentially changed result. Native verification also checks live LUID/GUID.
func(g *DualScoped)VerifyCommitted(ctx context.Context,p lifecycle.Profile)error{
 g.mu.Lock();defer g.mu.Unlock()
 if e:=ctx.Err();e!=nil{return e}
 if p.ID==""||p!=g.committed||g.committedTunnel==nil{return errors.New("no committed scoped protection")}
 return g.call(g.verify,g.committedEndpoint,g.committedTunnel)
}
func(g *DualScoped)Release(ctx context.Context)error{
 g.mu.Lock();defer g.mu.Unlock()
 if e:=ctx.Err();e!=nil{return e}
 v,_,_:=syscall.SyscallN(g.remove,uintptr(unsafe.Pointer(&g.keys)));runtime.KeepAlive(g)
 if v!=0{return fmt.Errorf("native WFP release failed (0x%08x)",uint32(v))}
 if e:=g.verifyAbsentLocked();e!=nil{return e}
 g.held=lifecycle.Profile{};g.heldEndpoint=nil
 g.committed=lifecycle.Profile{};g.committedEndpoint=nil;g.committedTunnel=nil
 return nil
}

var _ lifecycle.Guard=(*DualScoped)(nil)
var _ lifecycle.GuardVerifier=(*DualScoped)(nil)

func(g *DualScoped)verifyAbsentLocked()error{
 v,_,_:=syscall.SyscallN(g.absent,uintptr(unsafe.Pointer(&g.keys)));runtime.KeepAlive(g)
 if v!=0{return fmt.Errorf("native WFP absence unverified (0x%08x)",uint32(v))}
 return nil
}
// VerifyAbsent checks all nine owned identifiers without modifying WFP.
func(g *DualScoped)VerifyAbsent(ctx context.Context)error{
 g.mu.Lock();defer g.mu.Unlock()
 if e:=ctx.Err();e!=nil{return e}
 return g.verifyAbsentLocked()
}

// VerifyHold requires the complete deny policy, with zero endpoint or
// tunnel exceptions, using the same read-only verification as Commit.
func(g *DualScoped)VerifyHold(ctx context.Context)error{
 g.mu.Lock();defer g.mu.Unlock()
 if e:=ctx.Err();e!=nil{return e}
 return g.call(g.verify,nil,nil)
}
