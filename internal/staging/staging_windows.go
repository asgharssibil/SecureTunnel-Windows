//go:build windows

// Package staging protects short-lived service profiles. Only elevated
// administrators and SYSTEM may access the file; DPAPI machine scope is
// necessary for an SCM worker running as LocalSystem. Never use this for
// ordinary user vaults. Production must additionally enforce protected
// installation/staging directory ancestry and signed binary provisioning.
package staging
import("errors";"os";"io";"path/filepath";"strings";"unsafe";"runtime";"golang.org/x/sys/windows";"securetunnel/windows/internal/storage")
const limit=8_000_000
const dacl="D:P(A;;FA;;;SY)(A;;FA;;;BA)"
func validatePath(path string)error{
 if !filepath.IsAbs(path)||filepath.Clean(path)!=path||strings.HasPrefix(path,`\\`)||filepath.Ext(path)!=".dpapi"{return errors.New("invalid staging path")}
 return nil
}
func Create(path string,data []byte)error{
 if e:=validatePath(path);e!=nil{return e}
 if len(data)==0||len(data)>limit{return errors.New("invalid staging payload")}
 var cipher []byte;var e error
 if filepath.Base(path)=="SecureTunnelWG.conf.dpapi"{cipher,e=storage.ProtectWireGuard(data)}else{cipher,e=storage.ProtectMachine(data)};if e!=nil{return e}
 sd,e:=windows.SecurityDescriptorFromString(dacl);if e!=nil{return errors.New("staging ACL failed")}
 sa:=windows.SecurityAttributes{Length:uint32(unsafe.Sizeof(windows.SecurityAttributes{})),SecurityDescriptor:sd}
 p,e:=windows.UTF16PtrFromString(path);if e!=nil{return errors.New("invalid staging path")}
 h,e:=windows.CreateFile(p,windows.GENERIC_WRITE|windows.READ_CONTROL,0,&sa,windows.CREATE_NEW,windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
 runtime.KeepAlive(sd);if e!=nil{return errors.New("staging file creation failed")}
 f:=os.NewFile(uintptr(h),path);if f==nil{windows.CloseHandle(h);return errors.New("staging file unavailable")}
 ok:=false;defer func(){f.Close();if !ok{os.Remove(path)}}()
 if e=checkHandle(h);e!=nil{return e}
 if _,e=f.Write(cipher);e!=nil{return errors.New("staging write failed")}
 if e=f.Sync();e!=nil{return errors.New("staging flush failed")}
 if e=f.Close();e!=nil{return errors.New("staging close failed")};ok=true;return nil
}
func checkHandle(h windows.Handle)error{
 var info windows.ByHandleFileInformation
 if e:=windows.GetFileInformationByHandle(h,&info);e!=nil||info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY)!=0||info.NumberOfLinks!=1{return errors.New("unsafe staging file")}
 sd,e:=windows.GetSecurityInfo(h,windows.SE_FILE_OBJECT,windows.DACL_SECURITY_INFORMATION)
 if e!=nil{return errors.New("staging ACL unavailable")}
 // Compare the complete DACL, not just presence of admin/system ACEs.
 // Windows may represent these two equivalent ACE orders.
 actual:=sd.String()
 if actual!=dacl&&actual!="D:P(A;;FA;;;BA)(A;;FA;;;SY)"{return errors.New("unexpected staging ACL")}
 return nil
}
func Read(path string)([]byte,error){
 if e:=validatePath(path);e!=nil{return nil,e}
 p,e:=windows.UTF16PtrFromString(path);if e!=nil{return nil,errors.New("invalid staging path")}
 h,e:=windows.CreateFile(p,windows.GENERIC_READ|windows.READ_CONTROL,windows.FILE_SHARE_READ,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OPEN_REPARSE_POINT,0)
 if e!=nil{return nil,errors.New("staged profile unavailable")}
 f:=os.NewFile(uintptr(h),path);if f==nil{windows.CloseHandle(h);return nil,errors.New("staged profile unavailable")};defer f.Close()
 if e=checkHandle(h);e!=nil{return nil,e}
 b,e:=io.ReadAll(io.LimitReader(f,16_000_001));if e!=nil||len(b)>16_000_000{return nil,errors.New("staged profile read failed")}
 var raw []byte
 if filepath.Base(path)=="SecureTunnelWG.conf.dpapi"{raw,e=storage.UnprotectWireGuard(b)}else{raw,e=storage.Unprotect(b)};if e!=nil||len(raw)>limit{return nil,errors.New("staged profile decryption failed")}
 return raw,nil
}
