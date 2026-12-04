//go:build windows && amd64

package session
import(
 "bytes"
 "encoding/json"
 "errors"
 "io"
 "net/netip"
 "path/filepath"
 "securetunnel/windows/internal/staging"
)
// RegistryEntry stores the original candidate and previously resolved
// addresses. It is provisioned by trusted service code, NOT an IPC path
// or arbitrary JSON from the GUI. Callers must own the protected root.
type RegistryEntry struct{
 ID string `json:"id"`
 Protocol string `json:"protocol"`
 Original string `json:"original"`
 Resolved netip.Addr `json:"resolved"`
 DNS netip.Addr `json:"dns"`
}
func(RegistryEntry)String()string{return "Registry entry (redacted)"}
func(r RegistryEntry)GoString()string{return r.String()}
type registryDisk struct{
 Version int `json:"version"`
 Entries []RegistryEntry `json:"entries"`
}
func compileRegistry(entries []RegistryEntry)([]Plan,error){
 if len(entries)==0||len(entries)>1500{return nil,errors.New("invalid registry count")}
 seen:=map[string]bool{}
 plans:=make([]Plan,0,len(entries))
 for _,entry:=range entries{
  if seen[entry.ID]{return nil,errors.New("duplicate registry ID")};seen[entry.ID]=true
  p,e:=Compile(entry.ID,entry.Protocol,entry.Original,entry.Resolved,entry.DNS);if e!=nil{return nil,errors.New("registry profile invalid")}
  plans=append(plans,p)
 }
 return plans,nil
}
// CreateRegistry is create-only. Existing registries are never overwritten
// without a future transactional replacement and active-session policy.
func CreateRegistry(root string,entries []RegistryEntry)error{
 if !filepath.IsAbs(root)||filepath.Clean(root)!=root{return errors.New("invalid registry root")}
 if _,e:=compileRegistry(entries);e!=nil{return e}
 b,e:=json.Marshal(registryDisk{Version:1,Entries:entries});if e!=nil{return errors.New("registry encoding failed")}
 defer func(){for i:=range b{b[i]=0}}()
 return staging.Create(filepath.Join(root,"session-registry.dpapi"),b)
}
func LoadRegistry(root string)([]Plan,error){
 if !filepath.IsAbs(root)||filepath.Clean(root)!=root{return nil,errors.New("invalid registry root")}
 b,e:=staging.Read(filepath.Join(root,"session-registry.dpapi"));if e!=nil{return nil,e}
 defer func(){for i:=range b{b[i]=0}}()
 d:=json.NewDecoder(bytes.NewReader(b));d.DisallowUnknownFields()
 var v registryDisk
 if d.Decode(&v)!=nil||d.Decode(new(any))!=io.EOF||v.Version!=1{return nil,errors.New("invalid registry format")}
 return compileRegistry(v.Entries)
}
