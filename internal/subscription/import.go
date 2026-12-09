// Package subscription handles bounded, non-executable subscription data.
// Classification is not a claim of native engine compatibility.
package subscription

import (
 "encoding/base64"
 "encoding/json"
 "errors"
 "net/url"
 "strconv"
 "strings"
 "unicode"
 "securetunnel/windows/internal/profile"
)
const MaxBody=8_000_000
const MaxEntries=1500
type Candidate struct{ protocol, raw string }
func(c Candidate)Protocol()string{return c.protocol}
func(c Candidate)Original()string{return c.raw}
func(c Candidate)String()string{return c.protocol+" candidate (redacted)"}
func(c Candidate)GoString()string{return c.String()}
type Result struct{ Candidates []Candidate; Skipped int }
func SourceURL(raw string)(*url.URL,error){
 u,e:=url.Parse(raw)
 if e!=nil||u.Scheme!="https"||u.Hostname()==""||u.User!=nil||u.Opaque!=""{return nil,errors.New("invalid HTTPS subscription source")}
 if p:=u.Port();p!=""{n,e:=strconv.ParseUint(p,10,16);if e!=nil||n==0{return nil,errors.New("invalid source port")}}
 // Subscription fragments are display labels, never HTTP request data.
 u.Fragment="";u.RawFragment=""
 return u,nil
}
func decode(s string)([]byte,bool){
 s=strings.Map(func(r rune)rune{if unicode.IsSpace(r){return -1};return r},s)
 for _,enc:=range []*base64.Encoding{base64.StdEncoding,base64.RawStdEncoding,base64.URLEncoding,base64.RawURLEncoding}{
  b,e:=enc.DecodeString(s);if e==nil&&len(b)>0&&len(b)<=MaxBody{return b,true}
 };return nil,false
}
func classify(s string)(Candidate,bool){
 i:=strings.Index(s,"://");if i<=0{return Candidate{},false}
 scheme:=strings.ToLower(s[:i]);body:=s[i+3:]
 if body==""||strings.IndexFunc(body,unicode.IsSpace)>=0{return Candidate{},false}
 switch scheme{
 case "vmess":
  b,ok:=decode(body);if !ok{return Candidate{},false};var j map[string]json.RawMessage;if json.Unmarshal(b,&j)!=nil||j["add"]==nil||j["id"]==nil{return Candidate{},false}
 case "ss":
  if !strings.Contains(body,"@"){if _,ok:=decode(strings.SplitN(body,"#",2)[0]);!ok{return Candidate{},false}}
 case "vless","trojan","hysteria2","hy2","tuic":
  u,e:=url.Parse(s);if e!=nil||u.Hostname()==""||u.User==nil||u.User.Username()==""{return Candidate{},false}
  p:=u.Port();if p!=""{n,e:=strconv.ParseUint(p,10,16);if e!=nil||n==0{return Candidate{},false}}else if scheme!="hy2"&&scheme!="hysteria2"{return Candidate{},false}
  q:=u.Query();for _,key:=range []string{"allowInsecure","insecure"}{v:=strings.ToLower(q.Get(key));if v=="1"||v=="true"{return Candidate{},false}}
 case "awg","wg":
  // Only documented textual native configuration encoded as base64.
  // Never downgrade AWG or treat opaque proprietary data as a tunnel.
  b,ok:=decode(strings.SplitN(body,"#",2)[0]);if !ok{return Candidate{},false}
  w,e:=profile.ParseWire(string(b),scheme=="awg");if e!=nil||scheme=="wg"&&w.Engine()!="WireGuard"{return Candidate{},false}
  return Candidate{w.Engine(),w.Original()},true
 case "vpn":
  // Retain opaque Amnezia candidates for explicit compatibility handling.
  // Do not present them as validated native configs.
  if _,ok:=decode(strings.SplitN(body,"#",2)[0]);!ok{return Candidate{},false}
 default:return Candidate{},false
 }
 if scheme=="hy2"{scheme="hysteria2"};return Candidate{scheme,s},true
}
func Parse(raw string)(Result,error){
 if len(raw)==0||len(raw)>MaxBody||strings.ContainsRune(raw,0){return Result{},errors.New("invalid subscription body")}
 s:=strings.TrimSpace(strings.TrimPrefix(raw,"\ufeff"))
 if strings.HasPrefix(s,"[Interface]")||strings.HasPrefix(strings.ToLower(s),"[interface]"){
  w,e:=profile.ParseWire(raw,false);if e!=nil{return Result{},errors.New("invalid native configuration")};return Result{Candidates:[]Candidate{{w.Engine(),raw}}},nil
 }
 if strings.HasPrefix(s,"{"){
  var j map[string]json.RawMessage
  if json.Unmarshal([]byte(s),&j)!=nil||j==nil{return Result{},errors.New("invalid JSON configuration")}
  if j["outbounds"]==nil&&j["endpoints"]==nil{return Result{},errors.New("unrecognized JSON configuration")}
  return Result{Candidates:[]Candidate{{"sing-box JSON",raw}}},nil
 }
 if !strings.Contains(s,"://"){if b,ok:=decode(s);ok{
  s=string(b)
  if strings.HasPrefix(strings.ToLower(strings.TrimSpace(strings.TrimPrefix(s,"\ufeff"))),"[interface]"){
   w,e:=profile.ParseWire(s,false);if e!=nil{return Result{},errors.New("invalid encoded native configuration")}
   return Result{Candidates:[]Candidate{{w.Engine(),w.Original()}}},nil
  }
 }}
 if strings.ContainsRune(s,0){return Result{},errors.New("invalid subscription body")}
 var out Result
 count:=0
 for _,line:=range strings.Split(s,"\n"){
  line=strings.TrimSpace(line);if line==""||strings.HasPrefix(line,"#"){continue}
  count++;if count>MaxEntries{return Result{},errors.New("subscription entry limit exceeded")}
  if c,ok:=classify(line);ok{out.Candidates=append(out.Candidates,c)}else{out.Skipped++}
 }
 if len(out.Candidates)==0{return out,errors.New("no recognized entries")}
 return out,nil
}
