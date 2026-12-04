//go:build windows

package control

import(
 "net"
 "runtime"
 "os"
 "golang.org/x/sys/windows"
)

var impersonatePipe=windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// Named-pipe impersonation is thread-local. Never use a client-supplied
// username or PID as an authorization proof. The caller has already read
// a request from the pipe. Impersonate only to query the token SID, never
// execute service commands under the client token.
func authenticatePipe(c net.Conn,userSID string)bool{
 fd,ok:=c.(interface{Fd()uintptr});if !ok{return false}
 runtime.LockOSThread()
 defer runtime.UnlockOSThread()
 v,_,_:=impersonatePipe.Call(fd.Fd());runtime.KeepAlive(c)
 if v==0{return false}
 defer func(){
  // Windows requires termination if RevertToSelf fails: continuing on an
  // impersonated thread could corrupt the security boundary.
  if windows.RevertToSelf()!=nil{os.Exit(5)}
 }()
 var token windows.Token
 if e:=windows.OpenThreadToken(windows.CurrentThread(),windows.TOKEN_QUERY,true,&token);e!=nil{return false}
 defer token.Close()
 u,e:=token.GetTokenUser();if e!=nil||u.User.Sid==nil{return false}
 sid:=u.User.Sid.String()
 return sid==userSID||sid=="S-1-5-18"
}
