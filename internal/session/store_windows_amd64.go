//go:build windows && amd64

package session
import(
 "context"
 "encoding/json"
 "bytes"
 "errors"
 "io"
 "os"
 "path/filepath"
 "strings"
 "sync"
 "securetunnel/windows/internal/staging"
 "securetunnel/windows/internal/engine"
 "securetunnel/windows/internal/lifecycle"
)
// PlanStore is an append-only machine-DPAPI registry. The root must be
// provisioned and exclusively controlled by the service/installer. Each
// ID is immutable: no replacement of a running plan during a transition.
// A malformed or tampered record prevents startup, not silent fallback.
type PlanStore struct{
 mu sync.RWMutex
 root string
 plans map[string]Plan
 total int64
 lease *staging.ProtectedRoot
 closed bool
}
const maxRegistryBytes=64_000_000
func OpenPlanStore(root string)(*PlanStore,error){
 bad:=errors.New("protected plan store unavailable")
 if !filepath.IsAbs(root)||filepath.Clean(root)!=root||strings.HasPrefix(root,`\\`){return nil,bad}
 d,e:=os.Lstat(root);if e!=nil||!d.IsDir()||d.Mode()&os.ModeSymlink!=0{return nil,bad}
 list,e:=os.ReadDir(root);if e!=nil||len(list)>1500{return nil,bad}
 s:=&PlanStore{root:root,plans:map[string]Plan{}}
 for _,f:=range list{
  name:=f.Name();id:=strings.TrimSuffix(name,".dpapi")
  if !validID(id)||name!=id+".dpapi"||f.IsDir(){return nil,bad}
  b,e:=staging.Read(filepath.Join(root,name));if e!=nil{return nil,bad}
  s.total+=int64(len(b))
  p,e:=decodePlanRecord(b)
  for i:=range b{b[i]=0}
  if e!=nil||p.target.ID!=id||s.total>maxRegistryBytes{return nil,bad}
  s.plans[id]=p
 }
 return s,nil
}
// OpenProtectedPlanStore is the installer-owned variant. Hold the root
// lease throughout all operations; ordinary CI fixtures may use OpenPlanStore.
func OpenProtectedPlanStore(root string)(*PlanStore,error){
 lease,e:=staging.OpenProtectedRoot(root);if e!=nil{return nil,e}
 s,e:=OpenPlanStore(lease.Path());if e!=nil{lease.Close();return nil,e}
 s.lease=lease;return s,nil
}
func(s *PlanStore)Close(){
 s.mu.Lock();defer s.mu.Unlock()
 s.closed=true
 if s.lease!=nil{s.lease.Close();s.lease=nil}
 s.plans=nil
}
type planRecord struct{
 Version int `json:"version"`
 Entry RegistryEntry `json:"entry"`
 SplitMode engine.SplitMode `json:"splitMode,omitempty"`
 SplitPaths []string `json:"splitPaths,omitempty"`
}
func compilePlanRecord(v planRecord)(Plan,error){
 bad:=errors.New("invalid plan record")
 e:=v.Entry
 switch v.Version{
 case 1:
  if v.SplitMode!=""||len(v.SplitPaths)!=0{return Plan{},bad}
  return Compile(e.ID,e.Protocol,e.Original,e.Resolved,e.DNS)
 case 2:
  if v.SplitMode!=engine.SplitBypassSelected&&v.SplitMode!=engine.SplitIncludeSelected{return Plan{},bad}
  // Off is necessary to reconstruct the stored plan, but never changes
  // the live manager's mode. The manager independently rejects it in
  // Smart or Strict before starting the engine.
  return CompileSplitPlan(e.ID,e.Protocol,e.Original,e.Resolved,e.DNS,lifecycle.Off,v.SplitMode,v.SplitPaths)
 default:return Plan{},bad
 }
}
func decodePlanRecord(b []byte)(Plan,error){
 d:=json.NewDecoder(bytes.NewReader(b));d.DisallowUnknownFields()
 var v planRecord
 if d.Decode(&v)!=nil||d.Decode(new(any))!=io.EOF{return Plan{},errors.New("invalid plan record")}
 return compilePlanRecord(v)
}
// Store accepts only compiler-created plans and recompiles before writing;
// the durable record stores original source data, never privileged raw JSON.
func(s *PlanStore)Store(ctx context.Context,p Plan)error{
 bad:=errors.New("plan storage rejected")
 if e:=ctx.Err();e!=nil{return e}
 entry:=RegistryEntry{ID:p.target.ID,Protocol:p.protocol,Original:p.original,Resolved:p.endpoint.Addr(),DNS:p.dns}
 record:=planRecord{Version:1,Entry:entry}
 if p.splitMode!=""{
  record.Version=2;record.SplitMode=p.splitMode
  if json.Unmarshal([]byte(p.splitPaths),&record.SplitPaths)!=nil{return bad}
 }
 check,e:=compilePlanRecord(record)
 if e!=nil||check!=p{return bad}
 b,e:=json.Marshal(record);if e!=nil{return bad}
 defer func(){for i:=range b{b[i]=0}}()
 s.mu.Lock();defer s.mu.Unlock()
 if e=ctx.Err();e!=nil{return e}
 if s.closed{return bad}
 if old,ok:=s.plans[entry.ID];ok{
  if old==p{return nil} // idempotent retry of the same accepted candidate
  return bad
 }
 if len(s.plans)>=1500||s.total+int64(len(b))>maxRegistryBytes{return bad}
 if e=staging.Create(filepath.Join(s.root,entry.ID+".dpapi"),b);e!=nil{return bad}
 // Durable commit precedes publication. A lost response can be retried.
 s.plans[entry.ID]=p;s.total+=int64(len(b))
 return nil
}
func(s *PlanStore)LookupPlan(id string)(Plan,error){
 s.mu.RLock();defer s.mu.RUnlock()
 p,ok:=s.plans[id];if s.closed||!ok{return Plan{},errors.New("profile unavailable")};return p,nil
}
