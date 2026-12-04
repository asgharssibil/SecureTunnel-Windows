package lifecycle

import("context";"errors";"testing";"time")

type monitoredGuard struct{*fake;lost,failHold bool}
func(g *monitoredGuard)VerifyCommitted(context.Context,Profile)error{
 if g.lost{return errors.New("missing filter")};return nil
}
func(g *monitoredGuard)Hold(c context.Context,p Profile)error{
 if g.failHold{return errors.New("hold unavailable")}
 return g.fake.Hold(c,p)
}
func TestGuardPolicyLoss(t *testing.T){
 f:=&fake{};g:=&monitoredGuard{fake:f};m,e:=New(g,f,time.Second);if e!=nil{t.Fatal(e)}
 if e=m.Switch(context.Background(),a);e!=nil{t.Fatal(e)}
 gen:=m.Status().Generation
 if !m.CheckCurrent(gen){t.Fatal("healthy policy rejected")}
 g.lost=true;f.events=nil
 if m.CheckCurrent(gen){t.Fatal("missing protection accepted")}
 s:=m.Status();if s.State!=Guarded||s.ErrorCode!="GUARD_POLICY_LOST"||s.Generation==gen{t.Fatal(s)}
 if len(f.events)!=2||f.events[0]!="hold"||f.events[1]!="stop"{t.Fatal(f.events)}
}
func TestGuardPolicyLossWithFailedHold(t *testing.T){
 f:=&fake{};g:=&monitoredGuard{fake:f};m,e:=New(g,f,time.Second);if e!=nil{t.Fatal(e)}
 if e=m.Switch(context.Background(),a);e!=nil{t.Fatal(e)}
 gen:=m.Status().Generation;g.lost=true;g.failHold=true;f.events=nil
 if m.CheckCurrent(gen){t.Fatal("missing protection accepted")}
 s:=m.Status();if s.State!=Failed||s.ErrorCode!="GUARD_POLICY_LOST_HOLD_FAILED"||s.Generation==gen{t.Fatal(s)}
 if len(f.events)!=1||f.events[0]!="stop"{t.Fatal(f.events)}
}
func TestCommitFailureReholdsBeforeStop(t *testing.T){
 m,f:=setup(t);f.fail="commit"
 if m.Switch(context.Background(),a)==nil{t.Fatal("commit error accepted")}
 n:=len(f.events)
 if n<3||f.events[n-3]!="commit"||f.events[n-2]!="hold"||f.events[n-1]!="stop"{t.Fatal(f.events)}
}
