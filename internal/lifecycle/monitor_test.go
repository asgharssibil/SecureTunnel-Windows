package lifecycle
import("context";"testing";"time")
func TestMonitorDetectsDataLoss(t *testing.T){
 m,f:=setup(t);if e:=m.Switch(context.Background(),a);e!=nil{t.Fatal(e)}
 gen:=m.Status().Generation
 if !m.CheckCurrent(gen){t.Fatal("healthy engine rejected")}
 f.fail="verify"
 if m.CheckCurrent(gen){t.Fatal("broken live engine accepted")}
 if s:=m.Status();s.State!=Guarded||s.ErrorCode!="DATA_PATH_LOST"{t.Fatal(s)}
 if m.CheckCurrent(gen){t.Fatal("retired observer accepted")}
 for _,e:=range f.events{if e=="release"{t.Fatal("guard released after failure")}}
}
func TestMonitorRejectsRetiredGeneration(t *testing.T){
 m,f:=setup(t);if e:=m.Switch(context.Background(),a);e!=nil{t.Fatal(e)}
 old:=m.Status().Generation
 if e:=m.Switch(context.Background(),b);e!=nil{t.Fatal(e)}
 before:=len(f.events)
 if m.CheckCurrent(old)||len(f.events)!=before||m.Status().ActiveID!=b.ID{t.Fatal("stale monitor changed active session")}
}
func TestMonitorCancel(t *testing.T){
 m,_:=setup(t);ctx,cancel:=context.WithCancel(context.Background());cancel()
 if e:=m.Monitor(ctx,time.Second);e!=nil{t.Fatal(e)}
 if e:=m.Monitor(ctx,time.Millisecond);e==nil{t.Fatal("unbounded monitoring accepted")}
}
