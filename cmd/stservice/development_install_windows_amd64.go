//go:build windows && amd64

package main

import(
 "context"
 "errors"
 "os"
 "path/filepath"
 "strings"
 "time"
 "golang.org/x/sys/windows"
 "golang.org/x/sys/windows/svc"
 "golang.org/x/sys/windows/svc/mgr"
 "securetunnel/windows/internal/control"
)

const previewDisplay="SecureTunnel Windows Development Status"
var errPreviewService=errors.New("development service registration or retirement unverified")

// Only the fixed administrator-owned Program Files installation is used.
// Native preview is opt-in. No caller-supplied executable path.
func previewExecutable()(string,error){
 exe,e:=os.Executable();if e!=nil{return "",errPreviewService}
 root:=os.Getenv("ProgramFiles")
 if !filepath.IsAbs(root)||!strings.EqualFold(filepath.Clean(exe),filepath.Join(root,"SecureTunnel Development","SecureTunnel.Service.exe")){return "",errPreviewService}
 for _,p:=range []string{exe,filepath.Dir(exe),root}{
  u,e:=windows.UTF16PtrFromString(p);if e!=nil{return "",errPreviewService}
  a,e:=windows.GetFileAttributes(u);if e!=nil||a&windows.FILE_ATTRIBUTE_REPARSE_POINT!=0{return "",errPreviewService}
 }
 return exe,nil
}
func previewIdentity(s *mgr.Service,exe string)bool{
 c,e:=s.Config();if e!=nil||c.DisplayName!=previewDisplay||c.ServiceType!=windows.SERVICE_WIN32_OWN_PROCESS||!strings.EqualFold(c.ServiceStartName,"LocalSystem"){return false}
 a,e:=windows.DecomposeCommandLine(c.BinaryPathName)
 if e!=nil||len(a)<2||!strings.EqualFold(a[0],exe){return false}
 if !(len(a)==2&&c.StartType==mgr.StartManual||len(a)==3&&c.StartType==mgr.StartAutomatic&&(a[2]=="--route-preview"||a[2]=="--global-guard")){return false}
 _,e=control.Descriptor(a[1]);return e==nil
}
func waitPreviewState(ctx context.Context,s *mgr.Service,target svc.State)error{
 for{
  if ctx.Err()!=nil{return errPreviewService}
  st,e:=s.Query();if e!=nil{return errPreviewService}
  if st.State==target{return nil}
  if target==svc.Running&&st.State==svc.Stopped{return errPreviewService}
  select{case <-ctx.Done():return errPreviewService;case <-time.After(150*time.Millisecond):}
 }
}
func deletePreview(ctx context.Context,s *mgr.Service,exe string)error{
 if !previewIdentity(s,exe){return errPreviewService}
 st,e:=s.Query();if e!=nil{return errPreviewService}
 if st.State!=svc.Stopped{
  _,_=s.Control(svc.Stop)
  if e=waitPreviewState(ctx,s,svc.Stopped);e!=nil{return e}
 }
 if !previewIdentity(s,exe){return errPreviewService}
 if e=s.Delete();e!=nil&&!errors.Is(e,windows.ERROR_SERVICE_MARKED_FOR_DELETE){return errPreviewService}
 return nil
}
func waitPreviewAbsent(ctx context.Context,m *mgr.Mgr)error{
 for{
  if ctx.Err()!=nil{return errPreviewService}
  s,e:=m.OpenService(name)
  if errors.Is(e,windows.ERROR_SERVICE_DOES_NOT_EXIST){return nil}
  if e==nil{_=s.Close()}else if !errors.Is(e,windows.ERROR_SERVICE_MARKED_FOR_DELETE){return errPreviewService}
  select{case <-ctx.Done():return errPreviewService;case <-time.After(150*time.Millisecond):}
 }
}
func installPreviewService(native,global bool)error{
 exe,e:=previewExecutable();if e!=nil{return e}
 u,e:=windows.GetCurrentProcessToken().GetTokenUser();if e!=nil{return errPreviewService}
 sid:=u.User.Sid.String();if _,e=control.Descriptor(sid);e!=nil{return errPreviewService}
 m,e:=mgr.Connect();if e!=nil{return errPreviewService};defer m.Disconnect()
 // Create-only. An existing service of any kind is never replaced.
 args:=[]string{sid}
 cfg:=mgr.Config{DisplayName:previewDisplay,ServiceType:windows.SERVICE_WIN32_OWN_PROCESS,StartType:mgr.StartManual,ErrorControl:mgr.ErrorNormal}
 if native{
  if e=preparePreview(exe);e!=nil{return e}
  if global{args=append(args,"--global-guard")}else{args=append(args,"--route-preview")}
  cfg.StartType=mgr.StartAutomatic
  cfg.Dependencies=[]string{"BFE","Nsi","TcpIp"}
 }
 s,e:=m.CreateService(name,exe,cfg,args...)
 if e!=nil{return errPreviewService}
 success:=false
 defer func(){
  if !success{
   ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second)
   _=deletePreview(ctx,s,exe);cancel()
  }
  _=s.Close()
 }()
 if !previewIdentity(s,exe){return errPreviewService}
 if e=s.Start();e!=nil{return errPreviewService}
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
 if e=waitPreviewState(ctx,s,svc.Running);e!=nil{return e}
 success=true;return nil
}
func uninstallPreviewService()error{
 exe,e:=previewExecutable();if e!=nil{return e}
 m,e:=mgr.Connect();if e!=nil{return errPreviewService};defer m.Disconnect()
 s,e:=m.OpenService(name)
 if errors.Is(e,windows.ERROR_SERVICE_DOES_NOT_EXIST){return retirePreview(exe)}
 if e!=nil{return errPreviewService}
 ctx,cancel:=context.WithTimeout(context.Background(),135*time.Second);defer cancel()
 e=deletePreview(ctx,s,exe);closeErr:=s.Close()
 if e!=nil||closeErr!=nil{return errPreviewService}
 if e=waitPreviewAbsent(ctx,m);e!=nil{return e}
 return retirePreview(exe)
}
