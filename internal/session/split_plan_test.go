package session
import("net/netip";"testing";"securetunnel/windows/internal/engine";"securetunnel/windows/internal/lifecycle")
func TestCompileSplitPlan(t *testing.T){
 ip,dns:=netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53")
 raw:="trojan://synthetic@example.test:443"
 paths:=[]string{`C:\Apps\browser.exe`}
 base,e:=Compile(id,"trojan",raw,ip,dns);if e!=nil{t.Fatal(e)}
 for _,mode:=range []engine.SplitMode{engine.SplitBypassSelected,engine.SplitIncludeSelected}{
  p,e:=CompileSplitPlan(id,"trojan",raw,ip,dns,lifecycle.Off,mode,paths)
  if e!=nil||p.Target()!=base.Target()||p.Endpoint()!=base.Endpoint()||p.SplitMode()!=mode||p.config==base.config||p.splitPaths==""{t.Fatal("split plan mismatch",e)}
  for _,kill:=range []lifecycle.KillMode{lifecycle.Strict,lifecycle.Smart}{if _,e=CompileSplitPlan(id,"trojan",raw,ip,dns,kill,mode,paths);e==nil{t.Fatal("unsafe protected bypass")}}
 }
 p,e:=CompileSplitPlan(id,"trojan",raw,ip,dns,lifecycle.Strict,engine.SplitDisabled,nil);if e!=nil||p!=base{t.Fatal("full tunnel changed",e)}
}

func TestLabSplitRejectsStaleAndBroadComplement(t *testing.T){
 ip,dns:=netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53")
 raw:="trojan://synthetic@example.test:443"
 paths:=[]string{"C:\\Apps\\browser.exe"}
 policy:=&SplitPolicy{ProfileID:id,Mode:engine.SplitBypassSelected,Paths:paths}
 for _,mode:=range []engine.SplitMode{engine.SplitBypassSelected,engine.SplitIncludeSelected}{
  p,e:=CompileSplitPlan(id,"trojan",raw,ip,dns,lifecycle.Off,mode,paths);if e!=nil{t.Fatal(e)}
  if p.MatchesLabSplit(nil)||p.MatchesLabSplit(policy)!=(mode==engine.SplitBypassSelected){t.Fatal("incorrect split admission")}
  stale:=*policy;stale.Paths=[]string{"C:\\Apps\\other.exe"}
  if p.MatchesLabSplit(&stale){t.Fatal("stale policy accepted")}
 }
 full,e:=Compile(id,"trojan",raw,ip,dns);if e!=nil{t.Fatal(e)}
 if !full.MatchesLabSplit(nil)||full.MatchesLabSplit(policy){t.Fatal("implicit fallback accepted")}
}
