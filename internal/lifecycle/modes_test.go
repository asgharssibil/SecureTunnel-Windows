package lifecycle
import("context";"errors";"testing";"time")
type modeGuard struct{*fake}
func(g modeGuard)VerifyCommitted(context.Context,Profile)error{return nil}
func TestKillModes(t *testing.T){
 for _,mode:=range []KillMode{Off,Smart,Strict}{t.Run(string(mode),func(t *testing.T){
  f:=&fake{};m,e:=NewWithMode(context.Background(),modeGuard{f},f,time.Second,mode);if e!=nil{t.Fatal(e)}
  if mode==Strict{if m.Status().State!=Guarded||len(f.events)!=1||f.events[0]!="hold"{t.Fatal("strict did not arm")}}else if len(f.events)!=0{t.Fatal("unexpected startup protection")}
  if e=m.Switch(context.Background(),a);e!=nil{t.Fatal(e)}
  if (f.events[len(f.events)-1]=="release")!=(mode==Off){t.Fatal("wrong connected policy")}
  if !m.ReportFailure(m.Status().Generation){t.Fatal("loss not handled")}
  if mode==Off{if m.Status().State!=Failed||f.events[len(f.events)-1]!="release"{t.Fatal("off retained hold after confirmed cleanup")}}else if m.Status().State!=Guarded||f.events[len(f.events)-1]!="stop"{t.Fatal("protected failure did not hold")}
  if e=m.DisconnectUser();e!=nil{t.Fatal(e)}
  if mode==Strict{if m.Status().State!=Guarded{t.Fatal("strict released")}}else if m.Status().State!=Disconnected{t.Fatal("explicit disconnect did not release")}
  n:=len(f.events);if e=m.Shutdown();e!=nil{t.Fatal(e)}
  if mode!=Strict&&len(f.events)!=n{t.Fatal("shutdown rearmed explicitly disconnected session")}
 })}
}
func TestKillModeRejectsUnverifiedGuard(t *testing.T){
 f:=&fake{};if _,e:=NewWithMode(context.Background(),f,f,time.Second,Smart);e==nil{t.Fatal("unverified guard accepted")}
}
func TestOffDoesNotReleaseOnStopFailure(t *testing.T){
 f:=&fake{};m,e:=NewWithMode(context.Background(),modeGuard{f},f,time.Second,Off);if e!=nil{t.Fatal(e)}
 if e=m.Switch(context.Background(),a);e!=nil{t.Fatal(e)}
 f.events=nil;f.fail="stop"
 if e=m.DisconnectUser();e==nil{t.Fatal("stop failure accepted")}
 for _,v:=range f.events{if v=="release"{t.Fatal("released after failed stop")}}
}

type restrictedFactory struct{*fake}
type restrictedEngine struct{*fake}
func(f restrictedFactory)New(Profile)(Engine,error){return restrictedEngine{f.fake},nil}
func(restrictedEngine)AllowsKillMode(mode KillMode)bool{return mode==Off}
func TestRestrictedEngineModeBeforeTransition(t *testing.T){
 for _,mode:=range []KillMode{Smart,Strict,Off}{
  f:=&fake{}
  m,e:=NewWithMode(context.Background(),modeGuard{f},restrictedFactory{f},time.Second,mode);if e!=nil{t.Fatal(e)}
  f.events=nil
  before:=m.Status()
  e=m.Switch(context.Background(),b)
  if mode==Off{if e!=nil||m.Status().State!=Connected{t.Fatal("off denied",e)};continue}
  if e==nil||m.Status()!=before{t.Fatal("protected mode accepted split")}
  if len(f.events)!=1||f.events[0]!="validate"{t.Fatal("guard or engine changed before policy check",f.events)}
 }
}

func TestIdleBootstrapRestoresGuardAndRejectsLiveSession(t *testing.T){
 for _,mode:=range []KillMode{Off,Smart,Strict}{
  f:=&fake{};m,e:=NewWithMode(context.Background(),modeGuard{f},f,time.Second,mode);if e!=nil{t.Fatal(e)}
  f.events=nil
  before:=m.Status();called:=false
  if e=m.WithIdleBootstrap(context.Background(),func(context.Context)error{called=true;return errors.New("synthetic failed lookup")});e==nil||!called{t.Fatal("failed lookup reported success")}
  if m.Status()!=before{t.Fatal("idle status changed")}
  want:=[]string{"hold","hold"};if mode!=Strict{want=append(want,"release")}
  if len(f.events)!=len(want){t.Fatal(f.events)};for i,v:=range want{if f.events[i]!=v{t.Fatal(f.events)}}
  if e=m.Switch(context.Background(),a);e!=nil{t.Fatal(e)}
  f.events=nil;called=false
  if e=m.WithIdleBootstrap(context.Background(),func(context.Context)error{called=true;return nil});e==nil||called||len(f.events)!=0{t.Fatal("live session modified")}
 }
}
func TestIdleBootstrapCannotRaceTransition(t *testing.T){
 f:=&fake{};m,e:=NewWithMode(context.Background(),modeGuard{f},f,time.Second,Strict);if e!=nil{t.Fatal(e)}
 m.operation.Lock()
 defer m.operation.Unlock()
 if e=m.WithIdleBootstrap(context.Background(),func(context.Context)error{t.Fatal("executed while locked");return nil});e==nil{t.Fatal("busy manager accepted bootstrap")}
}
