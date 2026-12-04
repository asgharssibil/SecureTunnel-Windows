//go:build windows

// Package vault stores user-owned candidate profiles using user-scope DPAPI.
// It is deliberately not opened by LocalSystem. Entries are untrusted data,
// not authorized privileged engine configurations.
package vault
import(
 "context"
 "crypto/rand"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "time"
 "golang.org/x/sys/windows"
 "securetunnel/windows/internal/storage"
 "securetunnel/windows/internal/subscription"
)
const maxStored=8_000_000
const maxCount=1500
type entry struct { ID string `json:"id"`; Protocol string `json:"protocol"`; Raw string `json:"raw"` }
type Metadata struct { ID string `json:"id"`; Protocol string `json:"protocol"` }
type disk struct { Version int `json:"version"`; Entries []entry `json:"entries"` }
type Vault struct{dir string}
func New(dir string)(*Vault,error){
 if !filepath.IsAbs(dir)||filepath.Clean(dir)!=dir{return nil,errors.New("invalid vault directory")}
 if e:=os.MkdirAll(dir,0700);e!=nil{return nil,errors.New("vault directory unavailable")}
 if e:=checkPath(dir,true);e!=nil{return nil,e}
 return &Vault{dir},nil
}
func checkPath(path string,dir bool)error{
 p,e:=windows.UTF16PtrFromString(path);if e!=nil{return errors.New("invalid vault path")}
 a,e:=windows.GetFileAttributes(p)
 if e!=nil{return e}
 if a&windows.FILE_ATTRIBUTE_REPARSE_POINT!=0||(a&windows.FILE_ATTRIBUTE_DIRECTORY!=0)!=dir{return errors.New("unsafe vault path")}
 return nil
}
func(v *Vault)locked(ctx context.Context,f func(*disk)error)error{
 if e:=checkPath(v.dir,true);e!=nil{return errors.New("vault directory unavailable")}
 p:=filepath.Join(v.dir,"profiles.lock")
 if e:=checkPath(p,false);e!=nil&&!os.IsNotExist(e){return errors.New("unsafe lock path")}
 lock,e:=os.OpenFile(p,os.O_CREATE|os.O_RDWR,0600);if e!=nil{return errors.New("vault lock unavailable")};defer lock.Close()
 var ov windows.Overlapped
 for{
  if e=ctx.Err();e!=nil{return errors.New("vault operation canceled")}
  e=windows.LockFileEx(windows.Handle(lock.Fd()),windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,0,1,0,&ov)
  if e==nil{break}
  if e!=windows.ERROR_LOCK_VIOLATION{return errors.New("vault lock failed")}
  select{case <-ctx.Done():return errors.New("vault busy");case <-time.After(50*time.Millisecond):}
 }
 defer windows.UnlockFileEx(windows.Handle(lock.Fd()),0,1,0,&ov)
 d,e:=v.load();if e!=nil{return e};return f(d)
}
func(v *Vault)load()(*disk,error){
 p:=filepath.Join(v.dir,"profiles.dpapi")
 if e:=checkPath(p,false);os.IsNotExist(e){return &disk{Version:1,Entries:[]entry{}},nil}else if e!=nil{return nil,errors.New("unsafe vault file")}
 f,e:=os.Open(p);if e!=nil{return nil,errors.New("vault read failed")};defer f.Close()
 b,e:=io.ReadAll(io.LimitReader(f,16_000_001));if e!=nil||len(b)>16_000_000{return nil,errors.New("vault read failed")}
 plain,e:=storage.Unprotect(b);if e!=nil{return nil,errors.New("vault authentication failed")}
 defer func(){for i:=range plain{plain[i]=0}}()
 var d disk
 if len(plain)>maxStored||json.Unmarshal(plain,&d)!=nil||d.Version!=1||len(d.Entries)>maxCount{return nil,errors.New("vault data invalid")}
 seen:=map[string]bool{}
 for _,x:=range d.Entries{if !validID(x.ID)||seen[x.ID]||x.Protocol==""||x.Raw==""{return nil,errors.New("vault data invalid")};seen[x.ID]=true}
 return &d,nil
}
func(v *Vault)save(d *disk)error{
 plain,e:=json.Marshal(d);if e!=nil||len(plain)>maxStored{return errors.New("vault size limit")}
 defer func(){for i:=range plain{plain[i]=0}}()
 encrypted,e:=storage.Protect(plain);if e!=nil{return errors.New("vault encryption failed")}
 f,e:=os.CreateTemp(v.dir,"profiles-*.tmp");if e!=nil{return errors.New("vault staging failed")}
 tmp:=f.Name();defer os.Remove(tmp)
 _,e=f.Write(encrypted);if e==nil{e=f.Sync()};closeErr:=f.Close()
 if e!=nil||closeErr!=nil{return errors.New("vault write failed")}
 dst:=filepath.Join(v.dir,"profiles.dpapi")
 if e=checkPath(dst,false);e!=nil&&!os.IsNotExist(e){return errors.New("unsafe vault destination")}
 from,e:=windows.UTF16PtrFromString(tmp);if e!=nil{return errors.New("invalid vault path")}
 to,e:=windows.UTF16PtrFromString(dst);if e!=nil{return errors.New("invalid vault path")}
 if e=windows.MoveFileEx(from,to,windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH);e!=nil{return errors.New("vault commit failed")}
 return nil
}
func validID(id string)bool{b,e:=hex.DecodeString(id);return e==nil&&len(b)==16&&len(id)==32}
func(v *Vault)List(ctx context.Context)([]Metadata,error){
 result:=[]Metadata{}
 e:=v.locked(ctx,func(d *disk)error{for _,x:=range d.Entries{result=append(result,Metadata{x.ID,x.Protocol})};return nil})
 return result,e
}
func(v *Vault)Import(ctx context.Context,result subscription.Result)(int,error){
 added:=0
 e:=v.locked(ctx,func(d *disk)error{
  hashes:=map[[32]byte]bool{};for _,x:=range d.Entries{hashes[sha256.Sum256([]byte(x.Raw))]=true}
  for _,c:=range result.Candidates{
   raw:=c.Original();h:=sha256.Sum256([]byte(raw));if hashes[h]{continue}
   if len(d.Entries)>=maxCount{return errors.New("vault entry limit")}
   var id [16]byte;if _,e:=rand.Read(id[:]);e!=nil{return errors.New("profile ID generation failed")}
   d.Entries=append(d.Entries,entry{hex.EncodeToString(id[:]),c.Protocol(),raw});hashes[h]=true;added++
  }
  if added==0{return nil};return v.save(d)
 })
 if e!=nil{return 0,e};return added,nil
}
func(v *Vault)Delete(ctx context.Context,id string)error{
 if !validID(id){return errors.New("invalid profile ID")}
 return v.locked(ctx,func(d *disk)error{
  for i,x:=range d.Entries{if x.ID==id{d.Entries=append(d.Entries[:i],d.Entries[i+1:]...);return v.save(d)}}
  return errors.New("profile not found")
 })
}

// Selected returns only the explicitly requested candidate to the unprivileged
// client. The service never opens the user vault or accepts a client file path.
func(v *Vault)Selected(ctx context.Context,id string)(protocol,raw string,err error){
 if !validID(id){return "","",errors.New("invalid profile ID")}
 err=v.locked(ctx,func(d *disk)error{
  for _,x:=range d.Entries{if x.ID==id{protocol,raw=x.Protocol,x.Raw;return nil}}
  return errors.New("profile not found")
 })
 if err!=nil{return "","",err};return
}
