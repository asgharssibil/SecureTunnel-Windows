//go:build windows

// Unprivileged GUI helper. Secrets are accepted on stdin, never in arguments.
// Output contains only protocol and random profile ID.
package main
import("context";"encoding/json";"io";"os";"path/filepath";"strings";"time";"securetunnel/windows/internal/control";"securetunnel/windows/internal/profile";"securetunnel/windows/internal/subscription";"securetunnel/windows/internal/vault")
type reply struct{Profiles []vault.Metadata `json:"profiles,omitempty"`; Added int `json:"added"`; Skipped int `json:"skipped"`; Error string `json:"error,omitempty"`}
func run()reply{
 bad:=func(s string)reply{return reply{Error:s}}
 if len(os.Args)<2||len(os.Args)>3{return bad("INVALID_OPERATION")}
 base:=os.Getenv("LOCALAPPDATA");if !filepath.IsAbs(base){return bad("VAULT_UNAVAILABLE")}
 v,e:=vault.New(filepath.Join(base,"SecureTunnelWindows"));if e!=nil{return bad("VAULT_UNAVAILABLE")}
 ctx,cancel:=context.WithTimeout(context.Background(),30*time.Second);defer cancel()
 switch os.Args[1]{
 case "list":
  if len(os.Args)!=2{return bad("INVALID_OPERATION")}
 case "import","fetch":
  if len(os.Args)!=2{return bad("INVALID_OPERATION")}
  b,e:=io.ReadAll(io.LimitReader(os.Stdin,subscription.MaxBody+1));if e!=nil||len(b)>subscription.MaxBody{return bad("IMPORT_TOO_LARGE")}
  defer func(){for i:=range b{b[i]=0}}()
  var result subscription.Result
  if os.Args[1]=="fetch"{result,e=subscription.Fetch(ctx,strings.TrimSpace(string(b)))}else{result,e=subscription.Parse(string(b))}
  if e==subscription.ErrJSON{return bad("INVALID_JSON")}
  if e==subscription.ErrNoServers{return bad("NO_OUTBOUNDS")}
  if e!=nil&&os.Args[1]=="fetch"{return bad("SUBSCRIPTION_FAILED")}
  if e!=nil{return bad("IMPORT_REJECTED")}
  n,e:=v.Import(ctx,result);if e!=nil{return bad("VAULT_WRITE_FAILED")}
  list,e:=v.List(ctx);if e!=nil{return bad("VAULT_READ_FAILED")}
  return reply{Profiles:list,Added:n,Skipped:result.Skipped}
 case "provision":
  if len(os.Args)!=3{return bad("INVALID_OPERATION")}
  protocol,raw,e:=v.Selected(ctx,os.Args[2]);if e!=nil{return bad("PROFILE_UNAVAILABLE")}
  if (protocol=="WireGuard"||protocol=="AmneziaWG")&&!profile.FullWindowsRoutes(raw){return bad("DUAL_STACK_REQUIRED")}
  if e=control.ProvisionCandidate(ctx,control.ProvisionRequest{Version:control.Version,ProfileID:os.Args[2],Protocol:protocol,Original:raw});e!=nil{return bad("PROVISION_UNAVAILABLE")}
 case "delete":
  if len(os.Args)!=3{return bad("INVALID_OPERATION")};if e=v.Delete(ctx,os.Args[2]);e!=nil{return bad("DELETE_FAILED")}
 default:return bad("INVALID_OPERATION")
 }
 list,e:=v.List(ctx);if e!=nil{return bad("VAULT_READ_FAILED")};return reply{Profiles:list}
}
func main(){if len(os.Args)==3&&os.Args[1]=="vm-gateway"{st,e:=os.Stdout.Stat();if e!=nil||st.Mode()&os.ModeNamedPipe==0{os.Exit(10)};os.Exit(gateway(os.Args[2]))};if len(os.Args)==3&&os.Args[1]=="host-exit"||len(os.Args)==2&&os.Args[1]=="guest-exit"{ip:=exitIP(context.Background(),nil);if ip==""{os.Exit(2)};os.Stdout.WriteString(ip);return};_ = json.NewEncoder(os.Stdout).Encode(run())}
