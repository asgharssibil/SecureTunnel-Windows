// Package profile implements preliminary import validation; native validation remains required.
package profile
import("encoding/base64";"errors";"net";"net/netip";"strconv";"strings")
const MaxSize=8_000_000
type Wire struct{raw string;engine string}
func(w Wire)Original()string{return w.raw}
func(w Wire)Engine()string{return w.engine}
func(w Wire)String()string{return "Wire profile (redacted)"}
func(w Wire)GoString()string{return w.String()}
var extensions=fields("jc jmin jmax s1 s2 s3 s4 h1 h2 h3 h4 i1 i2 i3 i4 i5 headerprotectionkey contentpaddingaddition rekeyaftertime rekeytimeout rejectaftertime keepalivetimeout maxhandshakeattempts randomtrailers disablecookies")
var iface=fields("privatekey address dns mtu listenport")
var peer=fields("publickey presharedkey endpoint allowedips persistentkeepalive")
func fields(s string)map[string]bool{m:=map[string]bool{};for _,k:=range strings.Fields(s){m[k]=true};return m}
func key(v string)bool{b,e:=base64.StdEncoding.Strict().DecodeString(v);return e==nil&&len(b)==32}
func endpoint(v string)bool{
 h,p,e:=net.SplitHostPort(v);if e!=nil{return false}
 n,e:=strconv.ParseUint(p,10,16);if e!=nil||n==0{return false}
 if ip,e:=netip.ParseAddr(h);e==nil{return ip.Zone()==""&&!ip.IsUnspecified()&&!ip.IsMulticast()&&!ip.IsLoopback()}
 h=strings.TrimSuffix(h,".");if len(h)==0||len(h)>253{return false}
 letter:=false
 for _,l:=range strings.Split(h,"."){if len(l)==0||len(l)>63||l[0]=='-'||l[len(l)-1]=='-'{return false};for _,c:=range l{if c>='a'&&c<='z'||c>='A'&&c<='Z'{letter=true}else if !(c>='0'&&c<='9'||c=='-'){return false}}}
 return letter
}
func prefixes(v string)bool{for _,p:=range strings.Split(v,","){if _,e:=netip.ParsePrefix(strings.TrimSpace(p));e!=nil{return false}};return true}
func ParseWire(raw string,forceAWG bool)(Wire,error){
 bad:=func(code string)(Wire,error){return Wire{},errors.New(code)}
 if len(raw)==0||len(raw)>MaxSize||strings.ContainsRune(raw,0){return bad("invalid profile length or encoding")}
 var sections []map[string]string
 isAWG:=forceAWG
 for _,line:=range strings.Split(strings.TrimPrefix(raw,"\ufeff"),"\n"){
 s:=strings.TrimSpace(line);if s==""||strings.HasPrefix(s,"#")||strings.HasPrefix(s,";"){continue}
 if strings.EqualFold(s,"[Interface]"){if len(sections)!=0{return bad("duplicate Interface")};sections=append(sections,map[string]string{});continue}
 if strings.EqualFold(s,"[Peer]"){if len(sections)==0||len(sections)>64{return bad("invalid peer count")};sections=append(sections,map[string]string{});continue}
 if len(sections)==0{return bad("missing Interface")}
 k,v,ok:=strings.Cut(s,"=");k=strings.ToLower(strings.TrimSpace(k));v=strings.TrimSpace(v)
 if !ok||v==""||strings.ContainsAny(v,"\r\n"){return bad("invalid field")}
 if len(sections)==1{if extensions[k]{isAWG=true}else if !iface[k]{return bad("unsupported Interface field")}}else if !peer[k]{return bad("unsupported Peer field")}
 m:=sections[len(sections)-1];if _,ok=m[k];ok{return bad("duplicate field")};m[k]=v
 }
 if len(sections)<2{return bad("missing peer")}
 i:=sections[0];if !key(i["privatekey"])||!prefixes(i["address"]){return bad("invalid interface key or address")}
 if v,ok:=i["dns"];ok{for _,s:=range strings.Split(v,","){a,e:=netip.ParseAddr(strings.TrimSpace(s));if e!=nil||a.Zone()!=""||a.IsUnspecified()||a.IsMulticast(){return bad("unsupported DNS server")}}}
 if v,ok:=i["mtu"];ok{n,e:=strconv.Atoi(v);if e!=nil||n<576||n>9000{return bad("invalid MTU")}}
 if v,ok:=i["listenport"];ok{if _,e:=strconv.ParseUint(v,10,16);e!=nil{return bad("invalid listen port")}}
 for _,p:=range sections[1:]{if !key(p["publickey"])||!endpoint(p["endpoint"])||!prefixes(p["allowedips"]){return bad("invalid peer key, endpoint or routes")};if v,ok:=p["presharedkey"];ok&&!key(v){return bad("invalid preshared key")};if v,ok:=p["persistentkeepalive"];ok&&!strings.EqualFold(v,"off"){if _,e:=strconv.ParseUint(v,10,16);e!=nil{return bad("invalid keepalive")}}}
 engine:="WireGuard";if isAWG{engine="AmneziaWG"};return Wire{raw:raw,engine:engine},nil
}
