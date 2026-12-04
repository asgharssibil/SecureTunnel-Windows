package engine
import("context";"encoding/base64";"encoding/json";"net/netip";"os";"strings";"testing";"time")
func extraFixtures()map[string]string{
 return map[string]string{
 "trojan":"trojan://synthetic-password@vpn.example.test:443?security=tls&sni=vpn.example.test",
 "hysteria2":"hy2://synthetic-password@vpn.example.test:443?sni=vpn.example.test&obfs=salamander&obfs-password=synthetic-obfs",
 "tuic":"tuic://11111111-2222-4333-8444-555555555555:synthetic-password@vpn.example.test:443?sni=vpn.example.test&congestion_control=bbr",
 "shadowsocks":"ss://"+base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:synthetic-password"))+"@vpn.example.test:443",
 "vmess":"vmess://"+base64.StdEncoding.EncodeToString([]byte(`{"v":"2","ps":"fixture","add":"vpn.example.test","port":"443","id":"11111111-2222-4333-8444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"vpn.example.test","path":"/test","tls":"tls","sni":"vpn.example.test"}`)),
 }
}
func TestExtraProxyPolicies(t *testing.T){
 ip,dns:=netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53")
 for typ,raw:=range extraFixtures(){t.Run(typ,func(t *testing.T){cfg,e:=CompileProxyLink(raw,ip,dns);if e!=nil||!json.Valid([]byte(cfg))||!strings.Contains(cfg,`"type":"`+typ+`"`)||!strings.Contains(cfg,`"detour":"proxy"`){t.Fatal("compile failed",e)}})}
 for _,raw:=range []string{"trojan://secret@vpn.example.test:443?allowInsecure=1","hy2://secret@vpn.example.test:443?obfs=unknown","ss://aes-256-gcm:secret@vpn.example.test:443?plugin=evil","tuic://invalid:secret@vpn.example.test:443"}{if _,e:=CompileProxyLink(raw,ip,dns);e==nil||strings.Contains(e.Error(),"secret"){t.Fatal("unsafe acceptance or disclosure")}}
}
func TestUpstreamExtraProxyPolicies(t *testing.T){
 p:=os.Getenv("ST_TEST_SING_BOX");if p==""{t.Skip("pinned engine unavailable")}
 for typ,raw:=range extraFixtures(){t.Run(typ,func(t *testing.T){
  cfg,e:=CompileProxyLink(raw,netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53"));if e!=nil{t.Fatal(e)}
  s,e:=NewSingBox(p,os.Getenv("ST_TEST_SING_BOX_SHA256"),cfg,func(context.Context,uint64)error{return nil},func(uint64){});if e!=nil{t.Fatal(e)}
  ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel();if e=s.Check(ctx);e!=nil{t.Fatal(e)}
 })}
}
