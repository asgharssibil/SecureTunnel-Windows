package session
import("context";"errors";"net/netip";"strings";"securetunnel/windows/internal/control";"securetunnel/windows/internal/engine";"securetunnel/windows/internal/lifecycle")
// Bootstrap must derive numeric endpoint and DNS from trusted service policy.
// It must not perform an unguarded network query. The request contains no
// override for those values. Store accepts only a fully validated plan.
type Bootstrap func(context.Context,string,string)(netip.Addr,netip.Addr,error)
type StorePlan func(context.Context,Plan)error
func Provision(bootstrap Bootstrap,store StorePlan)func(context.Context,control.ProvisionRequest)error{
 return provisionWithPolicy(bootstrap,store,nil)
}
// SplitPolicy is explicitly selected by trusted service/admin code, never
// inferred from a link or supplied by the provisioning pipe.
type SplitPolicy struct{
 ProfileID string
 Mode engine.SplitMode
 Paths []string
}
func ProvisionWithSplitPolicy(bootstrap Bootstrap,store StorePlan,policy SplitPolicy)(func(context.Context,control.ProvisionRequest)error,error){
 if !validID(policy.ProfileID)||(policy.Mode!=engine.SplitBypassSelected&&policy.Mode!=engine.SplitIncludeSelected){return nil,errors.New("invalid split policy")}
 // Validate path syntax using the same actual compiler as session plans.
 if _,e:=engine.CompileProxySplit("trojan://synthetic@example.test:443",netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53"),policy.Mode,policy.Paths);e!=nil{return nil,errors.New("invalid split policy")}
 policy.Paths=append([]string(nil),policy.Paths...)
 return provisionWithPolicy(bootstrap,store,&policy),nil
}
func provisionWithPolicy(bootstrap Bootstrap,store StorePlan,policy *SplitPolicy)func(context.Context,control.ProvisionRequest)error{
 return func(ctx context.Context,r control.ProvisionRequest)error{
  bad:=errors.New("candidate provisioning rejected")
  if bootstrap==nil||store==nil||r.Version!=control.Version||!validID(r.ProfileID){return bad}
  switch r.Protocol{case "WireGuard","AmneziaWG","vless","vmess","trojan","ss","hysteria2","tuic":default:return bad}
  if strings.ContainsRune(r.Original, 0)||strings.TrimSpace(r.Original)==""||len(r.Original)>control.MaxProvisionFrame||ctx.Err()!=nil{return bad}
  // Native engines cannot implement this split policy. Reject before DNS bootstrap.
  if policy!=nil&&r.ProfileID==policy.ProfileID&&(r.Protocol=="WireGuard"||r.Protocol=="AmneziaWG"){return bad}
  ip,dns,e:=bootstrap(ctx,r.Protocol,r.Original);if e!=nil||ctx.Err()!=nil{return bad}
  p,e:=Compile(r.ProfileID,r.Protocol,r.Original,ip,dns);if e!=nil||ctx.Err()!=nil{return bad}
  if policy!=nil&&r.ProfileID==policy.ProfileID{
   p,e=CompileSplitPlan(r.ProfileID,r.Protocol,r.Original,ip,dns,lifecycle.Off,policy.Mode,policy.Paths);if e!=nil||ctx.Err()!=nil{return bad}
  }
  if e=store(ctx,p);e!=nil{return bad};return nil
 }
}

// ProvisionRegistered recognizes an exact retry before performing DNS.
// An immutable registered ID may never be changed or implicitly downgraded
// to a different split or resolver policy. A new hostname requires idle
// bootstrap. Endpoint refresh for an existing ID is a separate operation.
func ProvisionRegistered(lookup func(string)(Plan,error),next func(context.Context,control.ProvisionRequest)error,policy *SplitPolicy,dns netip.Addr)func(context.Context,control.ProvisionRequest)error{
 return func(ctx context.Context,r control.ProvisionRequest)error{
  bad:=errors.New("registered candidate rejected")
  if ctx.Err()!=nil||lookup==nil||next==nil||r.Version!=control.Version||!validID(r.ProfileID){return bad}
  if p,e:=lookup(r.ProfileID);e==nil{
   if p.target.ID!=r.ProfileID||p.protocol!=r.Protocol||p.original!=r.Original||p.dns!=dns||!p.MatchesLabSplit(policy){return bad}
   return nil
  }
  return next(ctx,r)
 }
}
