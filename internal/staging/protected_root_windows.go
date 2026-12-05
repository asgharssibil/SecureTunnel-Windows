//go:build windows

package staging
import(
 "errors"
 "path/filepath"
 "strings"
 "runtime"
 "unsafe"
 "golang.org/x/sys/windows"
)
const rootDACL="D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
// ProtectedRoot pins every ancestor and the directory itself by holding
// non-delete-sharing handles. Reject reparse points, require the root
// owner to be SYSTEM or Administrators, and compare the entire root DACL.
// A privileged administrator remains trusted; this is not protection
// against a hostile kernel or administrator. Keep the lease for all I/O.
type ProtectedRoot struct{path string; handles []windows.Handle}
func(r *ProtectedRoot)Path()string{return r.path}
func(r *ProtectedRoot)Close(){
 for i:=len(r.handles)-1;i>=0;i--{_ = windows.CloseHandle(r.handles[i])}
 r.handles=nil
}
func rootPath(path string)bool{
 vol:=filepath.VolumeName(path)
 if !filepath.IsAbs(path)||filepath.Clean(path)!=path||len(vol)!=2||vol[1]!=':'||len(path)<=3{return false}
 if strings.ContainsAny(path[2:],":\x00*?<>|\"/"){return false}
 for _,part:=range strings.Split(path[3:],"\\" ){if part==""||strings.TrimSpace(part)!=part||strings.HasSuffix(part,"."){return false}}
 return true
}
func pinDirectory(path string,root bool)(windows.Handle,error){
 bad:=errors.New("protected directory unavailable")
 p,e:=windows.UTF16PtrFromString(path);if e!=nil{return 0,bad}
 // FILE_READ_ATTRIBUTES/READ_CONTROL alone are metadata-only accesses:
 // Windows can ignore share restrictions for such handles. Request
 // directory data access so this is a real non-delete-sharing lease.
 access:=uint32(windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES);if root{access|=windows.READ_CONTROL}
 h,e:=windows.CreateFile(p,access,windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
 if e!=nil{return 0,bad}
 ok:=false;defer func(){if !ok{windows.CloseHandle(h)}}()
 var info windows.ByHandleFileInformation
 if e=windows.GetFileInformationByHandle(h,&info);e!=nil||info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY==0||info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT!=0{return 0,bad}
 if root{
  owner,e:=windows.GetSecurityInfo(h,windows.SE_FILE_OBJECT,windows.OWNER_SECURITY_INFORMATION);if e!=nil{return 0,bad}
  sid,_,e:=owner.Owner();if e!=nil||sid==nil{return 0,bad}
  id:=sid.String();if id!="S-1-5-18"&&id!="S-1-5-32-544"{return 0,bad}
  acl,e:=windows.GetSecurityInfo(h,windows.SE_FILE_OBJECT,windows.DACL_SECURITY_INFORMATION);if e!=nil{return 0,bad}
  actual:=acl.String()
  if actual!=rootDACL&&actual!="D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"{return 0,bad}
 }
 ok=true;return h,nil
}
func pinParents(path string)(*ProtectedRoot,error){
 if !rootPath(path){return nil,errors.New("invalid protected directory path")}
 r:=&ProtectedRoot{path:path}
 var chain []string
 for p:=filepath.Dir(path);;p=filepath.Dir(p){chain=append(chain,p);if filepath.Dir(p)==p{break}}
 for i:=len(chain)-1;i>=0;i--{h,e:=pinDirectory(chain[i],false);if e!=nil{r.Close();return nil,e};r.handles=append(r.handles,h)}
 return r,nil
}
func(r *ProtectedRoot)pinRoot()error{
 h,e:=pinDirectory(r.path,true);if e!=nil{return e}
 r.handles=append(r.handles,h);return nil
}
// CreateProtectedRoot is create-only and never takes ownership of an
// existing directory. Parent handles are pinned before creating it.
func CreateProtectedRoot(path string)(*ProtectedRoot,error){
 r,e:=pinParents(path);if e!=nil{return nil,e}
 ok:=false;defer func(){if !ok{r.Close()}}()
 sd,e:=windows.SecurityDescriptorFromString("O:BA"+rootDACL);if e!=nil{return nil,errors.New("directory security descriptor unavailable")}
 sa:=windows.SecurityAttributes{Length:uint32(unsafe.Sizeof(windows.SecurityAttributes{})),SecurityDescriptor:sd}
 p,e:=windows.UTF16PtrFromString(path);if e!=nil{return nil,errors.New("invalid directory path")}
 e=windows.CreateDirectory(p,&sa);runtime.KeepAlive(sd)
 if e!=nil{return nil,errors.New("protected directory creation failed")}
 if e=r.pinRoot();e!=nil{return nil,e}
 ok=true;return r,nil
}
func OpenProtectedRoot(path string)(*ProtectedRoot,error){
 r,e:=pinParents(path);if e!=nil{return nil,e}
 if e=r.pinRoot();e!=nil{r.Close();return nil,e};return r,nil
}
