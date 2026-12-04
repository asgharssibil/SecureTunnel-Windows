//go:build windows && amd64

package session
import("context";"net/netip";"os";"testing";"securetunnel/windows/internal/engine";"securetunnel/windows/internal/lifecycle")
func TestFactoryPreparesWithoutSideEffects(t *testing.T){
 root:=t.TempDir()
 p,e:=Compile(id,"trojan","trojan://synthetic-secret@example.test:443",netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53"))
 if e!=nil{t.Fatal(e)}
 f,e:=NewFactory(Binaries{},root,[]Plan{p},func(Plan)engine.Probe{return func(context.Context,uint64)error{return nil}},func(uint64){})
 if e!=nil{t.Fatal(e)}
 if _,e=f.Lookup(id);e!=nil{t.Fatal(e)}
 if _,e=f.New(lifecycle.Profile{ID:id,Engine:"WireGuard"});e==nil{t.Fatal("mismatched engine accepted")}
 if e=f.Validate(context.Background(),p.Target());e==nil{t.Fatal("missing binary accepted")}
 candidate,e:=f.New(p.Target());if e!=nil{t.Fatal(e)}
 if e=candidate.Start(context.Background(),p.Target(),1);e==nil{t.Fatal("missing binary started")}
 if e=candidate.Stop(context.Background());e!=nil{t.Fatal(e)}
 entries,e:=os.ReadDir(root);if e!=nil||len(entries)!=0{t.Fatal("unexpected staging side effect",e)}
}
