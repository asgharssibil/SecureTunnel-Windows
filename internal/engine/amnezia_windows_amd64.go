//go:build windows && amd64

package engine

import(
 "errors"
 "runtime"
 "syscall"
 "unsafe"
 "securetunnel/windows/internal/profile"
)
var loadLibraryEx=syscall.NewLazyDLL("kernel32.dll").NewProc("LoadLibraryExW")
// RunAmneziaService calls the official AWG v3 embedded service ABI:
// bool WireGuardTunnelService(const wchar_t* config, const wchar_t* name).
// It blocks until the SCM tunnel service stops. Call ONLY from the dedicated
// service host process with an installer-owned library, never from the GUI.
// A supervisor must independently establish guard, readiness and cleanup.
// Upstream logging requires redaction review before production deployment.
func RunAmneziaService(path,digest,raw string)error{
 w,e:=profile.ParseWire(raw,true);if e!=nil||w.Engine()!="AmneziaWG"{return errors.New("invalid AmneziaWG config")}
 if e=VerifyBinary(path,digest);e!=nil{return e}
 p,e:=syscall.UTF16PtrFromString(path);if e!=nil{return errors.New("invalid native library path")}
 // LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32
 h,_,_:=loadLibraryEx.Call(uintptr(unsafe.Pointer(p)),0,0x100|0x800)
 runtime.KeepAlive(p)
 if h==0{return errors.New("native library could not be loaded")}
 // Keep the Go c-shared library resident until process exit.
 proc,e:=syscall.GetProcAddress(syscall.Handle(h),"WireGuardTunnelService");if e!=nil{return errors.New("native AmneziaWG ABI unavailable")}
 config,e:=syscall.UTF16FromString(w.Original());if e!=nil{return errors.New("invalid native config")}
 defer func(){for i:=range config{config[i]=0}}()
 name,e:=syscall.UTF16FromString("SecureTunnelAWG");if e!=nil{return errors.New("invalid service name")}
 ret,_,_:=syscall.SyscallN(proc,uintptr(unsafe.Pointer(&config[0])),uintptr(unsafe.Pointer(&name[0])))
 runtime.KeepAlive(config);runtime.KeepAlive(name)
 if ret&0xff==0{return errors.New("native tunnel service failed")}
 return nil
}
