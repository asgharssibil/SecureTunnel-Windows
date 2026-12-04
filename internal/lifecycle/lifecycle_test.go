package lifecycle
import("context";"errors";"sync";"testing";"time")
type fake struct{events []string;fail string}
func(f *fake)step(s string)error{f.events=append(f.events,s);if s==f.fail{return errors.New("synthetic secret")};return nil}
func(f *fake)Hold(context.Context,Profile)error{return f.step("hold")}
func(f *fake)Commit(context.Context,Profile)error{return f.step("commit")}
func(f *fake)Release(context.Context)error{return f.step("release")}
func(f *fake)Validate(context.Context,Profile)error{return f.step("validate")}
func(f *fake)New(Profile)(Engine,error){return f,nil}
func(f *fake)Start(context.Context,Profile,uint64)error{return f.step("start")}
func(f *fake)Verify(context.Context)error{return f.step("verify")}
func(f *fake)Stop(context.Context)error{return f.step("stop")}
func setup(t *testing.T)(*Manager,*fake){t.Helper();f:=&fake{};m,e:=New(f,f,time.Second);if e!=nil{t.Fatal(e)};return m,f}
var a=Profile{"a","AmneziaWG"}
var b=Profile{"b","sing-box"}
func TestSwitchStress(t *testing.T){
 m,f:=setup(t)
 for i:=0;i<100;i++{p:=a;if i%2==1{p=b};if e:=m.Switch(context.Background(),p);e!=nil{t.Fatal(e)}
 s:=m.Status();if s.State!=Connected||s.ActiveID!=p.ID||s.Generation!=uint64(i+1){t.Fatal(s)}
 if i>0&&m.ReportFailure(s.Generation-1){t.Fatal("accepted retired observer")}}
 if len(f.events)!=599{t.Fatal(len(f.events))}
}
func TestGuardFailure(t *testing.T){m,f:=setup(t);if e:=m.Switch(context.Background(),a);e!=nil{t.Fatal(e)};f.events=nil;f.fail="hold";if m.Switch(context.Background(),b)==nil{t.Fatal("accepted failure")};if len(f.events)!=3||f.events[1]!="hold"||f.events[2]!="stop"||m.Status().State!=Failed{t.Fatal(f.events,m.Status())}}
func TestVerificationFailure(t *testing.T){m,f:=setup(t);f.fail="verify";if m.Switch(context.Background(),a)==nil{t.Fatal("accepted failure")};s:=m.Status();if s.State!=Guarded||s.ActiveID!=""||s.ErrorCode!="ROUTE_VERIFICATION_FAILED"{t.Fatal(s)};for _,e:=range f.events{if e=="commit"||e=="release"{t.Fatal(e)}}}
func TestConcurrent(t *testing.T){m,_:=setup(t);var wg sync.WaitGroup;for i:=0;i<40;i++{wg.Add(1);go func(){defer wg.Done();if e:=m.Switch(context.Background(),a);e!=nil{t.Error(e)}}()};wg.Wait();if m.Status().Generation!=40{t.Fatal(m.Status())}}
func TestCurrentFailureAndDisconnect(t *testing.T){m,_:=setup(t);if m.Switch(context.Background(),a)!=nil{t.Fatal("switch")};if !m.ReportFailure(m.Status().Generation)||m.Status().State!=Guarded{t.Fatal(m.Status())};if m.Disconnect(false)!=nil||m.Status().State!=Guarded{t.Fatal(m.Status())};if m.Disconnect(true)!=nil||m.Status().State!=Disconnected{t.Fatal(m.Status())}}
func TestStopFailureDoesNotStartReplacement(t *testing.T){m,f:=setup(t);if e:=m.Switch(context.Background(),a);e!=nil{t.Fatal(e)};f.events=nil;f.fail="stop";if m.Switch(context.Background(),b)==nil{t.Fatal("accepted stop failure")};if m.Status().State!=Guarded||m.Status().ActiveID!=""{t.Fatal(m.Status())};for _,e:=range f.events{if e=="start"||e=="release"||e=="commit"{t.Fatal(e)}}}
func TestCommitFailureRetainsGuard(t *testing.T){m,f:=setup(t);f.fail="commit";if m.Switch(context.Background(),a)==nil{t.Fatal("accepted commit failure")};if m.Status().State!=Guarded{t.Fatal(m.Status())};for _,e:=range f.events{if e=="release"{t.Fatal(e)}}}
