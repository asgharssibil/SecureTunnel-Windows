package subscription
import("encoding/base64";"fmt";"strings";"testing")
func TestMultiSubscription(t *testing.T){
 raw:="vless://synthetic@vpn.example.test:443?security=reality\ntrojan://synthetic@vpn.example.test:443\nunknown://synthetic\nhy2://synthetic@vpn.example.test\ntuic://user:synthetic@vpn.example.test:443"
 for _,s:=range []string{raw,base64.RawStdEncoding.EncodeToString([]byte(raw))}{
 r,e:=Parse(s);if e!=nil||len(r.Candidates)!=4||r.Skipped!=1{t.Fatal("unexpected candidate count")}
 if strings.Contains(fmt.Sprintf("%+v %#v",r.Candidates,r.Candidates),"synthetic"){t.Fatal("secret disclosure")}
 }
}
func TestURLAndMalformed(t *testing.T){
 for _,s:=range []string{"http://example.test/a","https://user:secret@example.test/a","https://example.test/a#token","https://example.test:0/a"}{if _,e:=SourceURL(s);e==nil{t.Fatal("invalid source accepted")}}
 if _,e:=SourceURL("https://example.test:8443/path?token=synthetic");e!=nil{t.Fatal(e)}
 for _,s:=range []string{"vless://synthetic@host:443?allowInsecure=1","vless://synthetic@host:0","{\"bad\":true}",strings.Repeat("x",MaxBody+1)}{if _,e:=Parse(s);e==nil||strings.Contains(e.Error(),"synthetic"){t.Fatal("invalid data accepted or disclosed")}}
}
