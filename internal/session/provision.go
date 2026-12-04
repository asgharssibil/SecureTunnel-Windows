package session
import("context";"errors";"net/netip";"securetunnel/windows/internal/control")
// Bootstrap must derive numeric endpoint and DNS from trusted service policy.
// It must not perform an unguarded network query. The request contains no
// override for those values. Store accepts only a fully validated plan.
type Bootstrap func(context.Context,string,string)(netip.Addr,netip.Addr,error)
type StorePlan func(context.Context,Plan)error
func Provision(bootstrap Bootstrap,store StorePlan)func(context.Context,control.ProvisionRequest)error{
 return func(ctx context.Context,r control.ProvisionRequest)error{
  bad:=errors.New("candidate provisioning rejected")
  if bootstrap==nil||store==nil||r.Version!=control.Version||!validID(r.ProfileID){return bad}
  switch r.Protocol{case "WireGuard","AmneziaWG","vless","vmess","trojan","ss","hysteria2","tuic":default:return bad}
  if len(r.Original)==0||len(r.Original)>control.MaxProvisionFrame||ctx.Err()!=nil{return bad}
  ip,dns,e:=bootstrap(ctx,r.Protocol,r.Original);if e!=nil||ctx.Err()!=nil{return bad}
  p,e:=Compile(r.ProfileID,r.Protocol,r.Original,ip,dns);if e!=nil||ctx.Err()!=nil{return bad}
  if e=store(ctx,p);e!=nil{return bad};return nil
 }
}
