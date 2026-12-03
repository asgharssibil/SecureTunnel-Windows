//go:build windows

// Package network contains read-only operating system route checks.
// These checks are necessary but not sufficient for VPN leak protection.
package network
import("context";"errors";"net/netip";"golang.org/x/sys/windows")
func BestInterface(ip netip.Addr)(uint32,error){
 if !ip.IsValid()||ip.IsUnspecified()||ip.IsMulticast()||ip.Zone()!=""{return 0,errors.New("invalid route target")}
 var sa windows.Sockaddr
 if ip.Is4(){sa=&windows.SockaddrInet4{Addr:ip.As4()}}else if ip.Is6()&&!ip.Is4In6(){sa=&windows.SockaddrInet6{Addr:ip.As16()}}else{return 0,errors.New("unsupported route target")}
 var index uint32
 if e:=windows.GetBestInterfaceEx(sa,&index);e!=nil||index==0{return 0,errors.New("best route unavailable")}
 return index,nil
}
type Expectation struct{Address netip.Addr;Interface uint32}
// VerifyRoutes checks the OS best interface for each requested destination.
// Caller must independently establish interface identity (LUID/GUID), ensure
// IPv4/IPv6 coverage, verify endpoint bootstrap and test actual data transfer.
func VerifyRoutes(ctx context.Context,expected []Expectation)error{
 if len(expected)==0||len(expected)>64{return errors.New("invalid route expectations")}
 for _,v:=range expected{
  if e:=ctx.Err();e!=nil{return e}
  i,e:=BestInterface(v.Address);if e!=nil||v.Interface==0||i!=v.Interface{return errors.New("route interface mismatch")}
 };return nil
}
