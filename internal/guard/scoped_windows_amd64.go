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
type Keys [7]windows.GUID
type Identity struct{LUID uint64;GUID windows.GUID}
type Endpoint struct{Address netip.AddrPort;Protocol uint32;Physical Identity}
type ResolveEndpoint func(context.Context,lifecycle.Profile)(*Endpoint,error)
type ResolveTunnel func(context.Context,lifecycle.Profile)(Identity,error)
type Scoped struct{
 keys Keys
 scope *uint16
 scopePath string
 apply,verify,remove uintptr
 endpoints ResolveEndpoint
 tunnel ResolveTunnel
 mu sync.Mutex
 committed lifecycle.Profile
 committedEndpoint *Endpoint
 committedTunnel *Identity
}
var iphelper=windows.NewLazySystemDLL("iphlpapi.dll")
var indexToLuid=iphelper.NewProc("ConvertInterfaceIndexToLuid")
var luidToGuid=iphelper.NewProc("ConvertInterfaceLuidToGuid")
func Interface(index uint32)(Identity,error){
 var id Identity
 if index==0{return id,errors.New("invalid interface index")}
 a,_,_:=indexToLuid.Call(uintptr(index),uintptr(unsafe.Pointer(&id.LUID)))
 if a!=0||id.LUID==0{return Identity{},errors.New("interface LUID unavailable")}
 a,_,_ = luidToGuid.Call(uintptr(unsafe.Pointer(&id.LUID)),uintptr(unsafe.Pointer(&id.GUID)))
 if a!=0||id.GUID==(windows.GUID{}){return Identity{},errors.New("interface GUID unavailable")}
 return id,nil
}
// NewKeys is for new, uniquely owned policy instances. Production recovery
// must persist and ACL-protect the exact keys before applying any policy.
func NewKeys()(Keys,error){
 var k Keys
 for i:=range k{
  b:=unsafe.Slice((*byte)(unsafe.Pointer(&k[i])),16)
  if _,e:=rand.Read(b);e!=nil{return Keys{},e}
  k[i].Data3=(k[i].Data3&0x0fff)|0x4000
  k[i].Data4[0]=(k[i].Data4[0]&0x3f)|0x80
 }
 return k,nil
}
func NewScoped(path,digest,scope string,keys Keys,ep ResolveEndpoint,tun ResolveTunnel)(*Scoped,error){
 if ep==nil||tun==nil||!filepath.IsAbs(scope)||filepath.Clean(scope)!=scope{return nil,errors.New("invalid scoped guard construction")}
 for i,v:=range keys{if v==(windows.GUID{}){return nil,errors.New("invalid guard keys")};for j:=0;j<i;j++{if keys[j]==v{return nil,errors.New("duplicate guard keys")}}}
 if unsafe.Sizeof(keys)!=112||unsafe.Sizeof(Identity{})!=24{return nil,errors.New("unexpected guard ABI")}
 if e:=engine.VerifyBinary(path,digest);e!=nil{return nil,e}
 dll,e:=syscall.UTF16PtrFromString(path);if e!=nil{return nil,e}
 name,e:=syscall.UTF16PtrFromString(scope);if e!=nil{return nil,e}
 // Trusted installation directory and signed manifests are required before
 // production usage. The development test supplies a CI-built binary hash.
 load:=windows.NewLazySystemDLL("kernel32.dll").NewProc("LoadLibraryExW")
 h,_,_:=load.Call(uintptr(unsafe.Pointer(dll)),0,0x100|0x800);runtime.KeepAlive(dll)
 if h==0{return nil,errors.New("native WFP library unavailable")}
 get:=func(n string)(uintptr,error){return syscall.GetProcAddress(syscall.Handle(h),n)}
 apply,e:=get("STApplyScopedV1");if e!=nil{return nil,e}
 verify,e:=get("STVerifyScopedV1");if e!=nil{return nil,e}
 remove,e:=get("STRemoveScopedV1");if e!=nil{return nil,e}
 // Leave the DLL resident for this process. No concurrent unload is allowed.
 return &Scoped{keys:keys,scope:name,scopePath:scope,apply:apply,verify:verify,remove:remove,endpoints:ep,tunnel:tun},nil
}
func(g *Scoped)call(proc uintptr,ep *Endpoint,tunnel *Identity)error{
 var ip *uint16;var port,protocol uintptr;var physical *Identity
 if ep!=nil{
  a:=ep.Address.Addr()
  if !a.IsValid()||a.IsUnspecified()||a.IsMulticast()||a.Is4In6()||a.Zone()!=""||ep.Address.Port()==0||(ep.Protocol!=6&&ep.Protocol!=17){return errors.New("invalid guard endpoint")}
  var e error;ip,e=syscall.UTF16PtrFromString(a.String());if e!=nil{return e}
  port=uintptr(ep.Address.Port());protocol=uintptr(ep.Protocol);physical=&ep.Physical
 }
 v,_,_:=syscall.SyscallN(proc,uintptr(unsafe.Pointer(&g.keys)),uintptr(unsafe.Pointer(g.scope)),uintptr(unsafe.Pointer(ip)),port,protocol,uintptr(unsafe.Pointer(physical)),uintptr(unsafe.Pointer(tunnel)))
 runtime.KeepAlive(g);runtime.KeepAlive(ip);runtime.KeepAlive(ep);runtime.KeepAlive(tunnel)
 if v!=0{return fmt.Errorf("native scoped WFP operation failed (0x%08x)",uint32(v))}
 return nil
}
func(g *Scoped)applyChecked(ep *Endpoint,tunnel *Identity)error{
 if e:=g.call(g.apply,ep,tunnel);e!=nil{return e}
 if e:=g.call(g.verify,ep,tunnel);e!=nil{
  // Fail closed within the executable scope if readback is not confirmed.
  _=g.call(g.apply,nil,nil)
  return e
 }
 return nil
}
func(g *Scoped)Hold(ctx context.Context,p lifecycle.Profile)error{
 g.mu.Lock();defer g.mu.Unlock()
 if e:=ctx.Err();e!=nil{return e}
 g.committed=lifecycle.Profile{};g.committedEndpoint=nil;g.committedTunnel=nil
 // Block both address families before resolving any exception. Resolver is
 // required to be local/cached and must not perform unguarded DNS or network.
 if e:=g.applyChecked(nil,nil);e!=nil{return e}
 if p.ID==""{return nil}
 ep,e:=g.endpoints(ctx,p);if e!=nil{return e}
 if e=ctx.Err();e!=nil{return e}
 if ep==nil{return nil}
 return g.applyChecked(ep,nil)
}
func(g *Scoped)Commit(ctx context.Context,p lifecycle.Profile)error{
 g.mu.Lock();defer g.mu.Unlock()
 if e:=ctx.Err();e!=nil{return e}
 ep,e:=g.endpoints(ctx,p);if e!=nil{return e}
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
func(g *Scoped)VerifyCommitted(ctx context.Context,p lifecycle.Profile)error{
 g.mu.Lock();defer g.mu.Unlock()
 if e:=ctx.Err();e!=nil{return e}
 if p.ID==""||p!=g.committed||g.committedTunnel==nil{return errors.New("no committed scoped protection")}
 return g.call(g.verify,g.committedEndpoint,g.committedTunnel)
}
func(g *Scoped)Release(ctx context.Context)error{
 g.mu.Lock();defer g.mu.Unlock()
 if e:=ctx.Err();e!=nil{return e}
 v,_,_:=syscall.SyscallN(g.remove,uintptr(unsafe.Pointer(&g.keys)));runtime.KeepAlive(g)
 if v!=0{return fmt.Errorf("native WFP release failed (0x%08x)",uint32(v))}
 g.committed=lifecycle.Profile{};g.committedEndpoint=nil;g.committedTunnel=nil
 return nil
}
var _ lifecycle.Guard=(*Scoped)(nil)

var _ lifecycle.GuardVerifier=(*Scoped)(nil)
