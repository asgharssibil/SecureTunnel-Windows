//go:build windows && amd64

package guard

import (
 "context"
 "encoding/json"
 "errors"
 "path/filepath"
 "strings"
 "golang.org/x/sys/windows"
 "securetunnel/windows/internal/lifecycle"
 "securetunnel/windows/internal/staging"
)

// Journal contains identifiers only, never profile credentials. A caller
// must provide a protected, non-reparse installer-owned directory, keep
// the journal for recovery and exclusively own the corresponding policy.
// This API is scoped only; it is not boot-time or global protection.
type journal struct {
 Version int
 Scope string
 Keys Keys
}
func validJournalKeys(keys Keys)bool{
 for i,k:=range keys{
  if k==(windows.GUID{}){return false}
  for j:=0;j<i;j++{if keys[j]==k{return false}}
 }
 return true
}
func validScope(scope string)bool{return filepath.IsAbs(scope)&&filepath.Clean(scope)==scope&&!strings.HasPrefix(scope,`\\`)}
func CreateJournal(path,scope string)(Keys,error){
 if !validScope(scope)||filepath.Base(path)!="wfp-policy.dpapi"{return Keys{},errors.New("invalid policy journal location")}
 k,e:=NewKeys();if e!=nil{return Keys{},e}
 b,e:=json.Marshal(journal{Version:1,Scope:scope,Keys:k});if e!=nil{return Keys{},e}
 if e=staging.Create(path,b);e!=nil{return Keys{},e}
 return k,nil
}
func ReadJournal(path,expectedScope string)(Keys,error){
 if !validScope(expectedScope)||filepath.Base(path)!="wfp-policy.dpapi"{return Keys{},errors.New("invalid policy journal location")}
 b,e:=staging.Read(path);if e!=nil{return Keys{},e}
 defer func(){for i:=range b{b[i]=0}}()
 var j journal
 if len(b)>4096||json.Unmarshal(b,&j)!=nil||j.Version!=1||j.Scope!=expectedScope||!validJournalKeys(j.Keys){return Keys{},errors.New("invalid policy journal")}
 return j.Keys,nil
}
// RecoverScoped always reestablishes a hold with no endpoint/tunnel
// exceptions. It deliberately does not restore a pre-crash permit or
// pretend a previous engine is still connected.
func RecoverScoped(ctx context.Context,dll,digest,scope,path string,ep ResolveEndpoint,tun ResolveTunnel)(*Scoped,error){
 k,e:=ReadJournal(path,scope);if e!=nil{return nil,e}
 g,e:=NewScoped(dll,digest,scope,k,ep,tun);if e!=nil{return nil,e}
 if e=g.Hold(ctx,lifecycle.Profile{});e!=nil{return nil,e}
 return g,nil
}
