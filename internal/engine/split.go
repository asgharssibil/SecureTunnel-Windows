package engine

import(
 "encoding/json"
 "errors"
 "net/netip"
 "regexp"
 "strings"
)

// SplitMode is an explicit per-executable policy for sing-box only.
// Full-tunnel is the default. Rules require trusted, installer/service-
// validated canonical executable paths. Unknown/unidentified processes stay
// on the proxy. This compiler alone does not qualify Windows process
// attribution or permit physical egress through the system-wide guard.
type SplitMode string
const(SplitDisabled SplitMode="Disabled";SplitBypassSelected SplitMode="BypassSelected";SplitIncludeSelected SplitMode="IncludeSelected")
func validWindowsExe(s string)bool{
 if len(s)<8||len(s)>1024||s[1]!=':'||s[2]!='\\'||!((s[0]>='A'&&s[0]<='Z')||(s[0]>='a'&&s[0]<='z'))||!strings.HasSuffix(strings.ToLower(s),".exe"){return false}
 if strings.ContainsAny(s[2:],":/\x00\r\n*?<>|\""){return false}
 for _,part:=range strings.Split(s[3:],"\\"){
  if part==""||part=="."||part==".."||strings.TrimSpace(part)!=part||strings.HasSuffix(part,"."){return false}
 }
 return true
}
// CompileProxySplit recompiles only supported URI inputs, never imported
// arbitrary JSON. Keep DNS hijacking before process routing, and the final
// route to proxy, including unidentified processes. A bypassed process may still send its own encrypted DNS
// directly, which is inherent in explicitly bypassing the VPN.
func CompileProxySplit(raw string,resolved,dns netip.Addr,mode SplitMode,paths []string)(string,error){
 bad:=errors.New("invalid per-application policy")
 if mode==SplitDisabled&&len(paths)==0{return CompileProxyLink(raw,resolved,dns)}
 if (mode!=SplitBypassSelected&&mode!=SplitIncludeSelected)||len(paths)==0||len(paths)>64{return "",bad}
 seen:=map[string]bool{}
 exact:=make([]string,0,len(paths))
 for _,p:=range paths{
  key:=strings.ToLower(p)
  if !validWindowsExe(p)||seen[key]{return "",bad};seen[key]=true
  exact=append(exact,"(?i)^"+regexp.QuoteMeta(p)+"$")
 }
 cfg,e:=CompileProxyLink(raw,resolved,dns);if e!=nil{return "",e}
 var v map[string]any
 if json.Unmarshal([]byte(cfg),&v)!=nil{return "",bad}
 route,ok:=v["route"].(map[string]any);if !ok{return "",bad}
 rules,ok:=route["rules"].([]any);if !ok{return "",bad}
 out,ok:=v["outbounds"].([]any);if !ok||len(out)!=1{return "",bad}
 route["find_process"]=true
 // Upstream exact process_path is case-sensitive, unlike ordinary Windows
 // path comparisons. Use an anchored, escaped case-insensitive regex.
 // This remains lexical matching, not verified executable file identity.
 if mode==SplitBypassSelected{
  rules=append(rules,map[string]any{"process_path_regex":exact,"action":"route","outbound":"explicit-bypass"})
 }else{
  // Selected paths use proxy first. Only identified ordinary absolute
  // executable paths may bypass; unknown/unsupported attribution remains
  // proxied. Do NOT set final=direct, which can leak on lookup failure.
  rules=append(rules,map[string]any{"process_path_regex":exact,"action":"route","outbound":"proxy"})
  rules=append(rules,map[string]any{"process_path_regex":[]string{`(?i)^[a-z]:\\(?:[^\\/:*?"<>|\x00-\x1f]+\\)*[^\\/:*?"<>|\x00-\x1f]+\.exepackage engine

import(
 "encoding/json"
 "errors"
 "net/netip"
 "regexp"
 "strings"
)

// SplitMode is an explicit per-executable policy for sing-box only.
// Full-tunnel is the default. Rules require trusted, installer/service-
// validated canonical executable paths. Unknown/unidentified processes stay
// on the proxy. This compiler alone does not qualify Windows process
// attribution or permit physical egress through the system-wide guard.
type SplitMode string
const(SplitDisabled SplitMode="Disabled";SplitBypassSelected SplitMode="BypassSelected";SplitIncludeSelected SplitMode="IncludeSelected")
func validWindowsExe(s string)bool{
 if len(s)<8||len(s)>1024||s[1]!=':'||s[2]!='\\'||!((s[0]>='A'&&s[0]<='Z')||(s[0]>='a'&&s[0]<='z'))||!strings.HasSuffix(strings.ToLower(s),".exe"){return false}
 if strings.ContainsAny(s[2:],":/\x00\r\n*?<>|\""){return false}
 for _,part:=range strings.Split(s[3:],"\\"){
  if part==""||part=="."||part==".."||strings.TrimSpace(part)!=part||strings.HasSuffix(part,"."){return false}
 }
 return true
}
// CompileProxySplit recompiles only supported URI inputs, never imported
// arbitrary JSON. Keep DNS hijacking before process routing, and the final
// route to proxy, including unidentified processes. A bypassed process may still send its own encrypted DNS
// directly, which is inherent in explicitly bypassing the VPN.
func CompileProxySplit(raw string,resolved,dns netip.Addr,mode SplitMode,paths []string)(string,error){
 bad:=errors.New("invalid per-application policy")
 if mode==SplitDisabled&&len(paths)==0{return CompileProxyLink(raw,resolved,dns)}
 if (mode!=SplitBypassSelected&&mode!=SplitIncludeSelected)||len(paths)==0||len(paths)>64{return "",bad}
 seen:=map[string]bool{}
 exact:=make([]string,0,len(paths))
 for _,p:=range paths{
  key:=strings.ToLower(p)
  if !validWindowsExe(p)||seen[key]{return "",bad};seen[key]=true
  exact=append(exact,"(?i)^"+regexp.QuoteMeta(p)+"$")
 }
 cfg,e:=CompileProxyLink(raw,resolved,dns);if e!=nil{return "",e}
 var v map[string]any
 if json.Unmarshal([]byte(cfg),&v)!=nil{return "",bad}
 route,ok:=v["route"].(map[string]any);if !ok{return "",bad}
 rules,ok:=route["rules"].([]any);if !ok{return "",bad}
 out,ok:=v["outbounds"].([]any);if !ok||len(out)!=1{return "",bad}
 route["find_process"]=true
},"action":"route","outbound":"explicit-bypass"})
 }
 route["rules"]=rules
 v["outbounds"]=append(out,map[string]any{"type":"direct","tag":"explicit-bypass"})
 b,e:=json.Marshal(v);if e!=nil{return "",bad};return string(b),nil
}
