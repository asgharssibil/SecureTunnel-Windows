package engine
import("context";"encoding/json";"net/netip";"os";"strings";"testing";"time")
const syntheticVLESS="vless://11111111-2222-4333-8444-555555555555@vpn.example.test:443?security=tls&type=ws&path=%2Ftest&host=vpn.example.test&sni=vpn.example.test"
func TestVLESSPolicy(t *testing.T){
 endpoint,dns:=netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53")
 cfg,e:=CompileVLESS(syntheticVLESS,endpoint,dns);if e!=nil||!json.Valid([]byte(cfg)){t.Fatal("compiler failed")}
 for _,must:=range []string{`"final":"proxy"`,`"detour":"proxy"`,`"strict_route":true`,`"server":"192.0.2.10"`,`"action":"hijack-dns"`}{if !strings.Contains(cfg,must){t.Fatal("required policy missing")}}
 for _,s:=range []string{syntheticVLESS+"&allowInsecure=1",syntheticVLESS+"&type=tcp",syntheticVLESS+"&mode=gun",strings.Replace(syntheticVLESS,"security=tls","security=none",1),strings.Replace(syntheticVLESS,"vpn.example.test:443","192.0.2.11:443",1)}{if _,e:=CompileVLESS(s,endpoint,dns);e==nil||strings.Contains(e.Error(),"11111111"){t.Fatal("unsupported policy accepted or disclosed")}}
}
func TestUpstreamVLESSPolicy(t *testing.T){
 p:=os.Getenv("ST_TEST_SING_BOX");if p==""{t.Skip("pinned upstream binary not supplied")}
 cfg,e:=CompileVLESS(syntheticVLESS,netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53"));if e!=nil{t.Fatal(e)}
 s,e:=NewSingBox(p,os.Getenv("ST_TEST_SING_BOX_SHA256"),cfg,func(context.Context,uint64)error{return nil},func(uint64){});if e!=nil{t.Fatal(e)}
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel();if e=s.Check(ctx);e!=nil{t.Fatal(e)}
}
