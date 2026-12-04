package engine
import("context";"encoding/json";"net/netip";"os";"testing";"time")
func TestProxySplitPolicy(t *testing.T){
 ip,dns:=netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53")
 raw:=extraFixtures()["trojan"]
 cfg,e:=CompileProxySplit(raw,ip,dns,SplitBypassSelected,[]string{`C:\Program Files\Synthetic\browser.exe`});if e!=nil{t.Fatal(e)}
 var v struct{
 Route struct{Final string;Find bool `json:"find_process"`;Rules []map[string]any}
 Outbounds []map[string]any
 DNS struct{Final string;Servers []map[string]any}
 }
 if json.Unmarshal([]byte(cfg),&v)!=nil||v.Route.Final!="proxy"||!v.Route.Find||len(v.Route.Rules)!=2||v.Route.Rules[0]["action"]!="hijack-dns"||v.Route.Rules[1]["outbound"]!="explicit-bypass"||len(v.Outbounds)!=2||v.DNS.Servers[0]["detour"]!="proxy"{t.Fatal("unsafe split default")}
 for _,paths:=range [][]string{nil,{"browser.exe"},{`C:\foo\..\browser.exe`},{`\\server\share\browser.exe`},{`C:\foo\*.exe`},{`C:\foo\browser.exe`,`c:\FOO\BROWSER.EXE`}}{
  if _,e=CompileProxySplit(raw,ip,dns,SplitBypassSelected,paths);e==nil{t.Fatal("unsafe path accepted")}
 }
 if _,e=CompileProxySplit(raw,ip,dns,SplitDisabled,[]string{`C:\foo\browser.exe`});e==nil{t.Fatal("implicit bypass")}
}
func TestUpstreamSplitPolicy(t *testing.T){
 p:=os.Getenv("ST_TEST_SING_BOX");if p==""{t.Skip("pinned engine unavailable")}
 cfg,e:=CompileProxySplit(extraFixtures()["trojan"],netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53"),SplitBypassSelected,[]string{`C:\Program Files\Synthetic\browser.exe`});if e!=nil{t.Fatal(e)}
 s,e:=NewSingBox(p,os.Getenv("ST_TEST_SING_BOX_SHA256"),cfg,func(context.Context,uint64)error{return nil},func(uint64){});if e!=nil{t.Fatal(e)}
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
 if e=s.Check(ctx);e!=nil{t.Fatal(e)}
}
