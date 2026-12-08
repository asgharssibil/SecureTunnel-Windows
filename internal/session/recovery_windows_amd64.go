//go:build windows && amd64

package session
import(
 "context"
 "errors"
 "net"
 "os"
 "path/filepath"
 "strings"
 "time"
 "securetunnel/windows/internal/engine"
 "securetunnel/windows/internal/staging"
 "golang.org/x/sys/windows"
)

// RecoverNativeSessions runs only during exclusive startup, after the
// caller establishes a verified hold and before starting any listeners.
// The session root is service-owned; a recognized, validated encrypted
// config plus exact SCM identity is required before retiring a worker.
// Unknown files, duplicate native records, or foreign services are not
// modified. No recursive cleanup or system-wide network reset.
func RecoverNativeSessions(ctx context.Context,root string,b Binaries)error{
 bad:=errors.New("native session recovery incomplete")
 lease,e:=staging.OpenProtectedRoot(root);if e!=nil{return bad};defer lease.Close()
 entries,e:=os.ReadDir(lease.Path());if e!=nil||len(entries)>128{return bad}
 type staged struct{dir,file,service string;worker *engine.WireGuard}
 records:=make([]staged,0,len(entries))
 seen:=map[string]bool{}
 probe:=func(context.Context,uint64)error{return bad}
 fail:=func(uint64){}
 for _,entry:=range entries{
  if ctx.Err()!=nil{return bad}
  name:=entry.Name()
  suffix:=strings.TrimPrefix(name,"session-")
  if suffix==name||len(suffix)==0||len(suffix)>20||!entry.IsDir(){return bad}
  for _,c:=range suffix{if c<'0'||c>'9'{return bad}}
  dir:=filepath.Join(root,name)
  // Windows junctions are reparse points even if a directory is reported.
  ptr,e:=windows.UTF16PtrFromString(dir);if e!=nil{return bad}
  attr,e:=windows.GetFileAttributes(ptr);if e!=nil||attr&windows.FILE_ATTRIBUTE_REPARSE_POINT!=0{return bad}
  files,e:=os.ReadDir(dir);if e!=nil||len(files)>1{return bad}
  rec:=staged{dir:dir}
  if len(files)==1{
   rec.file=filepath.Join(dir,files[0].Name())
   switch files[0].Name(){
   case "SecureTunnelWG.conf.dpapi":
    rec.service="WireGuardTunnel$SecureTunnelWG"
    rec.worker,e=engine.NewWireGuard(b.WireGuard,b.WireGuardSHA,rec.file,probe,fail)
   case "SecureTunnelAWG.dpapi":
    rec.service="SecureTunnelAWG"
    rec.worker,e=engine.NewAmneziaWG(b.AWGHost,b.AWGHostSHA,b.AWGDLL,b.AWGDLLSHA,rec.file,probe,fail)
   default:return bad
   }
   if e!=nil||seen[rec.service]{return bad}
   seen[rec.service]=true
  }
  records=append(records,rec)
 }
 // Refuse a reserved service without matching protected staging evidence.
 for _,name:=range []string{"SecureTunnelAWG","WireGuardTunnel$SecureTunnelWG"}{
  present,e:=engine.NativeServicePresent(name);if e!=nil||present&&!seen[name]{return bad}
 }
 for _,rec:=range records{
  if rec.worker!=nil{if e=rec.worker.RetireOrphan(ctx);e!=nil{return bad}}
 }
 // Confirm both services absent before touching any staging data.
 for _,name:=range []string{"SecureTunnelAWG","WireGuardTunnel$SecureTunnelWG"}{
  present,e:=engine.NativeServicePresent(name);if e!=nil||present{return bad}
 }
 // Do not remove config while a reserved adapter is still active, even
 // after SCM deletion. A surviving proxy adapter needs manual recovery.
 for{
  if ctx.Err()!=nil{return bad}
  list,e:=net.Interfaces();if e!=nil{return bad}
  active:=false
  for _,n:=range list{
   switch n.Name{case "SecureTunnelAWG","SecureTunnelWG","SecureTunnelProxy":
    if n.Flags&net.FlagUp!=0{active=true}
   }
  }
  if !active{break}
  select{case <-ctx.Done():return bad;case <-time.After(150*time.Millisecond):}
 }
 for _,rec:=range records{
  if ctx.Err()!=nil{return bad}
  if rec.file!=""{if e=os.Remove(rec.file);e!=nil&&!os.IsNotExist(e){return bad}}
  if e=os.Remove(rec.dir);e!=nil&&!os.IsNotExist(e){return bad}
 }
 return nil
}
