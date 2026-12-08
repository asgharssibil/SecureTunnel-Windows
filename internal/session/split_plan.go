package session
import("encoding/json";"errors";"net/netip";"securetunnel/windows/internal/engine";"securetunnel/windows/internal/lifecycle")
// CompileSplitPlan is a trusted service-side option, never a field from a
// share link. Preserve the same validated endpoint and engine identity.
// Until global WFP direct exceptions are qualified, split is allowed only
// with explicit Off mode. The production SCM does not enable it yet.
func CompileSplitPlan(id,protocol,raw string,resolved,dns netip.Addr,kill lifecycle.KillMode,mode engine.SplitMode,paths []string)(Plan,error){
 bad:=errors.New("split policy unavailable for requested engine or protection mode")
 p,e:=Compile(id,protocol,raw,resolved,dns);if e!=nil{return Plan{},e}
 if mode==engine.SplitDisabled&&len(paths)==0{return p,nil}
 if kill!=lifecycle.Off||p.target.Engine!="sing-box"{return Plan{},bad}
 cfg,e:=engine.CompileProxySplit(raw,resolved,dns,mode,paths);if e!=nil{return Plan{},e}
 // Preserve the serialized validated path list in a comparable plan;
 // the factory can verify policy identity without sharing a mutable slice.
 b,e:=json.Marshal(paths);if e!=nil{return Plan{},bad}
 p.config=cfg;p.splitMode=mode;p.splitPaths=string(b)
 return p,nil
}
func(p Plan)SplitMode()engine.SplitMode{
 if p.splitMode==""{return engine.SplitDisabled};return p.splitMode
}

// MatchesLabSplit refuses stale, unapproved or broad-complement split
// plans from the persistent registry. Full tunnel is always acceptable;
// a configured ID must not silently fall back to full tunnel either.
func(p Plan)MatchesLabSplit(policy *SplitPolicy)bool{
 if p.SplitMode()==engine.SplitDisabled{return policy==nil||policy.ProfileID!=p.target.ID}
 if policy==nil||p.target.ID!=policy.ProfileID||p.SplitMode()!=engine.SplitBypassSelected||policy.Mode!=engine.SplitBypassSelected{return false}
 b,e:=json.Marshal(policy.Paths)
 return e==nil&&p.splitPaths==string(b)
}
