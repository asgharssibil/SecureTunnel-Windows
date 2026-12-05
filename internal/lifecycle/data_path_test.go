package lifecycle
import("context";"testing";"time")
type dataEngine struct{*fake}
func(f dataEngine)VerifyDataPath(context.Context)error{return f.step("payload")}
type dataFactory struct{*fake}
func(f dataFactory)New(Profile)(Engine,error){return dataEngine{f.fake},nil}
func TestDataVerifiedManager(t *testing.T){
 f:=&fake{};m,e:=NewDataVerifiedManager(context.Background(),modeGuard{f},dataFactory{f},time.Second,Smart);if e!=nil{t.Fatal(e)}
 if e=m.Switch(context.Background(),a);e!=nil{t.Fatal(e)}
 n:=len(f.events);if f.events[n-2]!="commit"||f.events[n-1]!="payload"{t.Fatal(f.events)}
 f.fail="payload"
 if m.CheckCurrent(m.Status().Generation)||m.Status().State!=Guarded{t.Fatal("loss of payload ignored")}
}
func TestDataVerifiedManagerRejectsRouteOnly(t *testing.T){
 f:=&fake{};m,e:=NewDataVerifiedManager(context.Background(),modeGuard{f},f,time.Second,Smart);if e!=nil{t.Fatal(e)}
 if e=m.Switch(context.Background(),a);e==nil{t.Fatal("route only engine accepted")}
 for _,v:=range f.events{if v=="start"{t.Fatal("engine started without payload verifier")}}
}
func TestDataProbeFailureReholds(t *testing.T){
 f:=&fake{fail:"payload"};m,e:=NewDataVerifiedManager(context.Background(),modeGuard{f},dataFactory{f},time.Second,Smart);if e!=nil{t.Fatal(e)}
 if e=m.Switch(context.Background(),a);e==nil||m.Status().ErrorCode!="DATA_PATH_VERIFICATION_FAILED"{t.Fatal("payload failure accepted")}
 n:=len(f.events);if f.events[n-2]!="hold"||f.events[n-1]!="stop"{t.Fatal(f.events)}
}

func TestOffKeepsTransitionGuardUntilPayloadProof(t *testing.T){
 for _,fail:=range []bool{false,true}{
  f:=&fake{};if fail{f.fail="payload"}
  m,e:=NewDataVerifiedManager(context.Background(),modeGuard{f},dataFactory{f},time.Second,Off);if e!=nil{t.Fatal(e)}
  e=m.Switch(context.Background(),a)
  if (e!=nil)!=fail{t.Fatal("unexpected switch result",e)}
  n:=len(f.events)
  if fail{
   if n<4||f.events[n-4]!="payload"||f.events[n-3]!="hold"||f.events[n-2]!="stop"||f.events[n-1]!="release"{t.Fatal(f.events)}
  }else if n<2||f.events[n-2]!="payload"||f.events[n-1]!="release"{t.Fatal(f.events)}
  releases:=0;for _,event:=range f.events{if event=="release"{releases++}}
  if releases!=1{t.Fatal("premature release",f.events)}
 }
}
