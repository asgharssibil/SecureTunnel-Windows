//go:build windows

package network

import(
 "context"
 "errors"
 "fmt"
 "math/bits"
 "net"
 "net/netip"
 "syscall"
 "unsafe"
 "golang.org/x/sys/windows"
)

// InterfaceBinding captures a live Windows interface identity and source.
// It is used by trusted service code only, never by imported profile data.
// IP_UNICAST_IF/IPV6_UNICAST_IF select the actual outgoing socket interface;
// checking a route before a dial alone does not provide that constraint.
type InterfaceBinding struct{
 index uint32
 luid uint64
 guid windows.GUID
 source netip.Addr
}
var bindingIPHelper=windows.NewLazySystemDLL("iphlpapi.dll")
var bindingIndexToLUID=bindingIPHelper.NewProc("ConvertInterfaceIndexToLuid")
var bindingLUIDToGUID=bindingIPHelper.NewProc("ConvertInterfaceLuidToGuid")
var errInterfaceBinding=errors.New("socket interface binding unavailable")
func bindingIdentity(index uint32)(uint64,windows.GUID,error){
 var luid uint64;var guid windows.GUID
 if index==0{return 0,guid,errInterfaceBinding}
 r,_,_:=bindingIndexToLUID.Call(uintptr(index),uintptr(unsafe.Pointer(&luid)))
 if r!=0||luid==0{return 0,guid,errInterfaceBinding}
 r,_,_=bindingLUIDToGUID.Call(uintptr(unsafe.Pointer(&luid)),uintptr(unsafe.Pointer(&guid)))
 if r!=0||guid==(windows.GUID{}){return 0,guid,errInterfaceBinding}
 return luid,guid,nil
}
func sourceOnInterface(index uint32,source netip.Addr)bool{
 n,e:=net.InterfaceByIndex(int(index));if e!=nil||n.Flags&net.FlagUp==0{return false}
 addrs,e:=n.Addrs();if e!=nil{return false}
 for _,a:=range addrs{
  if p,e:=netip.ParsePrefix(a.String());e==nil&&p.Addr()==source{return true}
 }
 return false
}
func NewInterfaceBinding(index uint32,source netip.Addr)(InterfaceBinding,error){
 if !source.IsValid()||source.IsUnspecified()||source.IsMulticast()||source.Is4In6()||source.Zone()!=""||!sourceOnInterface(index,source){return InterfaceBinding{},errInterfaceBinding}
 luid,guid,e:=bindingIdentity(index);if e!=nil{return InterfaceBinding{},e}
 return InterfaceBinding{index:index,luid:luid,guid:guid,source:source},nil
}
func(b InterfaceBinding)Verify(ctx context.Context,target netip.Addr)error{
 if ctx.Err()!=nil||b.index==0||!target.IsValid()||target.IsUnspecified()||target.IsMulticast()||target.Is4In6()||target.Zone()!=""||target.Is4()!=b.source.Is4(){return errInterfaceBinding}
 index,e:=BestInterface(target);if e!=nil||index!=b.index{return errInterfaceBinding}
 luid,guid,e:=bindingIdentity(index)
 if e!=nil||luid!=b.luid||guid!=b.guid||!sourceOnInterface(index,b.source){return errInterfaceBinding}
 return nil
}
// Control is called before connect. Windows expects the IPv4 interface
// index in network byte order for SET, IPv6 in host byte order. GET
// returns the host-order index. Any mismatch aborts without fallback.
func(b InterfaceBinding)Control(ctx context.Context,network,address string,c syscall.RawConn)error{
 target,e:=netip.ParseAddrPort(address)
 if e!=nil||target.Port()==0||c==nil{return fmt.Errorf("%w: invalid socket target",errInterfaceBinding)}
 if b.Verify(ctx,target.Addr())!=nil{return fmt.Errorf("%w: pre-connect verification",errInterfaceBinding)}
 level,value:=0,int(bits.ReverseBytes32(b.index))
 if target.Addr().Is4(){if network!="tcp4"{return errInterfaceBinding}}else{
  if network!="tcp6"{return errInterfaceBinding}
  level,value=41,int(b.index)
 }
 const unicastIF=31
 var op error
 e=c.Control(func(fd uintptr){
  h:=windows.Handle(fd)
  if e:=windows.SetsockoptInt(h,level,unicastIF,value);e!=nil{op=fmt.Errorf("%w: setsockopt",errInterfaceBinding);return}
  got,e:=windows.GetsockoptInt(h,level,unicastIF)
  if e!=nil{op=fmt.Errorf("%w: getsockopt",errInterfaceBinding);return}
  // Winsock returns the interface index in host byte order for both
  // families. IPv4 SET uses network order; GET does not echo SET bytes.
  // Confirmed by the Windows Server 2022 native socket diagnostic.
  if uint32(got)!=b.index{op=fmt.Errorf("%w: readback mismatch",errInterfaceBinding)}
 })
 if e!=nil{return fmt.Errorf("%w: raw socket control",errInterfaceBinding)}
 if op!=nil{return op}
 if b.Verify(ctx,target.Addr())!=nil{return fmt.Errorf("%w: post-control verification",errInterfaceBinding)}
 return nil
}
