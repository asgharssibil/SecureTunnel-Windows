//go:build windows

// Package storage provides user-scoped DPAPI primitives. The profile store
// must additionally enforce file ACLs, atomic writes and user identity.
package storage
import("errors";"runtime";"syscall";"unsafe")
type blob struct{size uint32;data *byte}
var crypt32=syscall.NewLazyDLL("crypt32.dll")
var protect=crypt32.NewProc("CryptProtectData")
var unprotect=crypt32.NewProc("CryptUnprotectData")
var localFree=syscall.NewLazyDLL("kernel32.dll").NewProc("LocalFree")
const maxBlob=16_000_000
func transform(data []byte,decrypt bool, flags uintptr, name string)([]byte,error){
 if len(data)==0||len(data)>maxBlob{return nil,errors.New("invalid protected data size")}
 in:=blob{uint32(len(data)),&data[0]};out:=blob{}
 p:=protect;var desc *uint16;var outDesc *uint16;var arg uintptr
 if decrypt{p=unprotect;if name!=""{arg=uintptr(unsafe.Pointer(&outDesc))}}else if name!=""{var e error;desc,e=syscall.UTF16PtrFromString(name);if e!=nil{return nil,errors.New("invalid DPAPI name")};arg=uintptr(unsafe.Pointer(desc))}
 // CRYPTPROTECT_UI_FORBIDDEN, user scope (not LOCAL_MACHINE).
 ret,_,_:=p.Call(uintptr(unsafe.Pointer(&in)),arg,0,0,0,flags,uintptr(unsafe.Pointer(&out)))
 runtime.KeepAlive(data);runtime.KeepAlive(in);runtime.KeepAlive(desc)
 if outDesc!=nil{defer localFree.Call(uintptr(unsafe.Pointer(outDesc)))}
 if out.data!=nil{defer localFree.Call(uintptr(unsafe.Pointer(out.data)))}
 if ret==0||out.data==nil||out.size==0||out.size>maxBlob{return nil,errors.New("DPAPI operation failed")}
 src:=unsafe.Slice(out.data,int(out.size));result:=append([]byte(nil),src...)
 if decrypt{for i:=range src{src[i]=0};if name!=""{expected,_:=syscall.UTF16FromString(name);match:=outDesc!=nil;if match{for i,c:=range expected{if *(*uint16)(unsafe.Add(unsafe.Pointer(outDesc),i*2))!=c{match=false;break}}};if !match{for i:=range result{result[i]=0};return nil,errors.New("DPAPI name mismatch")}}}
 return result,nil
}
func Protect(data []byte)([]byte,error){return transform(data,false,1,"")}
func Unprotect(data []byte)([]byte,error){return transform(data,true,1,"")}

// ProtectMachine is only for a service-owned staging file with a verified restrictive DACL.
// Machine scope alone does not restrict which local account can decrypt the data.
func ProtectMachine(data []byte)([]byte,error){return transform(data,false,5,"")}

// WireGuard expects the tunnel name as the DPAPI description.
func ProtectWireGuard(data []byte)([]byte,error){return transform(data,false,5,"SecureTunnelWG")}
func UnprotectWireGuard(data []byte)([]byte,error){return transform(data,true,1,"SecureTunnelWG")}
