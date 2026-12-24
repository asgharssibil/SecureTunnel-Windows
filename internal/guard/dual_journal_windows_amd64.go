//go:build windows && amd64
package guard
import("context";"encoding/json";"errors";"path/filepath";"golang.org/x/sys/windows";"securetunnel/windows/internal/lifecycle";"securetunnel/windows/internal/staging")
type dualJournal struct{Version int;Scope string;Keys DualKeys}
func validDualJournalKeys(keys DualKeys)bool{
 for i,k:=range keys{if k==(windows.GUID{}){return false};for j:=0;j<i;j++{if keys[j]==k{return false}}};return true
}
func CreateDualJournal(path,scope string)(DualKeys,error){
 if !validScope(scope)||filepath.Base(path)!="wfp-policy-v2.dpapi"{return DualKeys{},errors.New("invalid V2 journal location")}
 k,e:=NewDualKeys();if e!=nil{return DualKeys{},e}
 b,e:=json.Marshal(dualJournal{2,scope,k});if e!=nil{return DualKeys{},e}
 if e=staging.Create(path,b);e!=nil{return DualKeys{},e};return k,nil
}
func ReadDualJournal(path,scope string)(DualKeys,error){
 if !validScope(scope)||filepath.Base(path)!="wfp-policy-v2.dpapi"{return DualKeys{},errors.New("invalid V2 journal location")}
 b,e:=staging.Read(path);if e!=nil{return DualKeys{},e}
 defer func(){for i:=range b{b[i]=0}}()
 var j dualJournal
 if len(b)>4096||json.Unmarshal(b,&j)!=nil||j.Version!=2||j.Scope!=scope||!validDualJournalKeys(j.Keys){return DualKeys{},errors.New("invalid V2 journal")}
 return j.Keys,nil
}
func RecoverDualScoped(ctx context.Context,dll,digest,scope,path string,ep ResolveDualEndpoint,tun ResolveTunnel)(*DualScoped,error){
 k,e:=ReadDualJournal(path,scope);if e!=nil{return nil,e}
 g,e:=NewDualScoped(dll,digest,scope,k,ep,tun);if e!=nil{return nil,e}
 if e=g.Hold(ctx,lifecycle.Profile{});e!=nil{return nil,e};return g,nil
}

// RemoveJournaledDualScoped is an offline administrative recovery helper.
// Caller must establish exclusive service ownership/no active service,
// pin the protected DLL and journal roots, and supply the original scope.
// Never create new keys, apply a hold, or delete the recovery journal here.
func OpenGlobal(dll,digest,scope,path,worker string,ep ResolveDualEndpoint,tun ResolveTunnel)(*DualScoped,error){
 k,e:=ReadDualJournal(path,scope);if e!=nil{return nil,e}
 return loadPolicy(dll,digest,worker,k,ep,tun,true)
}
func RemoveJournaledDualScoped(ctx context.Context,dll,digest,scope,path string)error{
 k,e:=ReadDualJournal(path,scope);if e!=nil{return e}
 g,e:=NewDualScoped(dll,digest,scope,k,
  func(context.Context,lifecycle.Profile)(*DualEndpoint,error){return nil,errors.New("offline cleanup")},
  func(context.Context,lifecycle.Profile)(Identity,error){return Identity{},errors.New("offline cleanup")})
 if e!=nil{return e}
 return g.Release(ctx)
}
