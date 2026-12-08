//go:build windows && amd64

package main

import(
 "context"
 "errors"
 "net"
 "os"
 "path/filepath"
 "time"
 "golang.org/x/sys/windows"
 "securetunnel/windows/internal/guard"
 "securetunnel/windows/internal/staging"
)

// Offline uninstall/recovery: do not race a stopped but registered service
// that may be restarted. Reject every registered reserved service, including
// marked-for-delete and inaccessible services. The administrator must
// serialize installer/SCM operations; this check is not an OS-wide lock.
func noOwnedServices()error{
 bad:=errors.New("reserved service or adapter still present")
 scm,e:=windows.OpenSCManager(nil,nil,windows.SC_MANAGER_CONNECT);if e!=nil{return bad}
 defer windows.CloseServiceHandle(scm)
 for _,n:=range []string{name,"SecureTunnelAWG","WireGuardTunnel$SecureTunnelWG"}{
  p,e:=windows.UTF16PtrFromString(n);if e!=nil{return bad}
  h,e:=windows.OpenService(scm,p,windows.SERVICE_QUERY_STATUS)
  if e==nil{windows.CloseServiceHandle(h);return bad}
  if e!=windows.ERROR_SERVICE_DOES_NOT_EXIST{return bad}
 }
 adapters,e:=net.Interfaces();if e!=nil{return bad}
 for _,a:=range adapters{
  switch a.Name{case "SecureTunnelAWG","SecureTunnelWG","SecureTunnelProxy":
   if a.Flags&net.FlagUp!=0{return bad}
  }
 }
 return nil
}
func removeScopedPolicy(root,dll,digest string)error{
 if e:=noOwnedServices();e!=nil{return e}
 scope,e:=os.Executable();if e!=nil{return e}
 scopeLease,e:=staging.OpenProtectedRoot(filepath.Dir(scope));if e!=nil{return e};defer scopeLease.Close()
 journalLease,e:=staging.OpenProtectedRoot(root);if e!=nil{return e};defer journalLease.Close()
 dllLease,e:=staging.OpenProtectedRoot(filepath.Dir(dll));if e!=nil{return e};defer dllLease.Close()
 if e=noOwnedServices();e!=nil{return e}
 ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);defer cancel()
 return guard.RemoveJournaledDualScoped(ctx,dll,digest,scope,filepath.Join(journalLease.Path(),"wfp-policy-v2.dpapi"))
}
