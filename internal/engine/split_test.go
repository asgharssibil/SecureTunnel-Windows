package engine
import("context";"encoding/json";"net/netip";"os";"regexp";"testing";"time")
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
 for _,mode:=range []SplitMode{SplitBypassSelected,SplitIncludeSelected}{t.Run(string(mode),func(t *testing.T){
 cfg,e:=CompileProxySplit(extraFixtures()["trojan"],netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53"),mode,[]string{`C:\Program Files\Synthetic\browser.exe`});if e!=nil{t.Fatal(e)}
 s,e:=NewSingBox(p,os.Getenv("ST_TEST_SING_BOX_SHA256"),cfg,func(context.Context,uint64)error{return nil},func(uint64){});if e!=nil{t.Fatal(e)}
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
 if e=s.Check(ctx);e!=nil{t.Fatal(e)}
 })}

}

func TestIncludeSelectedPolicy(t *testing.T){
 raw:=extraFixtures()["trojan"]
 ip,dns:=netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53")
 selected:=`C:\Program Files\Example (x64)\browser.exe`
 cfg,e:=CompileProxySplit(raw,ip,dns,SplitIncludeSelected,[]string{selected});if e!=nil{t.Fatal(e)}
 var v struct{Route struct{Final string;Rules []struct{Patterns []string `json:"process_path_regex"`;Action,Outbound string}};DNS struct{Servers []map[string]any}}
 if json.Unmarshal([]byte(cfg),&v)!=nil||v.Route.Final!="proxy"||len(v.Route.Rules)!=3||v.Route.Rules[0].Action!="hijack-dns"||v.Route.Rules[1].Outbound!="proxy"||v.Route.Rules[2].Outbound!="explicit-bypass"||v.DNS.Servers[0]["detour"]!="proxy"{t.Fatal("unsafe include policy")}
 selectedRule:=regexp.MustCompile(v.Route.Rules[1].Patterns[0])
 identifiedRule:=regexp.MustCompile(v.Route.Rules[2].Patterns[0])
 for _,p:=range []string{selected,`c:\PROGRAM FILES\EXAMPLE (X64)\BROWSER.EXE`}{if !selectedRule.MatchString(p){t.Fatal("selected path case mismatch")}}
 if selectedRule.MatchString(`C:\Program Files\Example x64\browser.exe`)||selectedRule.MatchString(selected+".exe"){t.Fatal("nonexact match")}
 if !identifiedRule.MatchString(`C:\Apps\other.exe`){t.Fatal("known app not routed")}
 for _,p:=range []string{"","browser.exe",`\\server\share\browser.exe`,`C:\Apps\browser.exe:stream`}{if identifiedRule.MatchString(p){t.Fatal("unknown path bypassed")}}
 if _,e=CompileProxySplit(raw,ip,dns,SplitIncludeSelected,nil);e==nil{t.Fatal("empty inclusion accepted")}
}
