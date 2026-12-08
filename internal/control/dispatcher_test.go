package control

import("context";"errors";"strings";"sync";"testing";"time";"securetunnel/windows/internal/lifecycle")
const testID="0123456789abcdef0123456789abcdef"
type testBackend struct{
 mu sync.Mutex
 state lifecycle.Status
 started,finish chan struct{}
 calls,stops int
}
func(b *testBackend)Status()lifecycle.Status{b.mu.Lock();defer b.mu.Unlock();return b.state}
func(b *testBackend)Switch(ctx context.Context,p lifecycle.Profile)error{
 b.mu.Lock();b.calls++;b.mu.Unlock()
 close(b.started)
 select{case <-b.finish:case <-ctx.Done():return ctx.Err()}
 b.mu.Lock();defer b.mu.Unlock()
 b.state=lifecycle.Status{State:lifecycle.Connected,ActiveID:p.ID,Generation:1,Engine:p.Engine};return nil
}
func(b *testBackend)Disconnect(release bool)error{
 b.mu.Lock();defer b.mu.Unlock()
 if release{return errors.New("unexpected release")}
 b.stops++;b.state=lifecycle.Status{State:lifecycle.Guarded};return nil
}
func TestDispatcherSingleFlight(t *testing.T){
 b:=&testBackend{started:make(chan struct{}),finish:make(chan struct{})}
 d,e:=NewDispatcher(b,func(id string)(lifecycle.Profile,error){if id!=testID{return lifecycle.Profile{},errors.New("secret")};return lifecycle.Profile{ID:id,Engine:"AmneziaWG"},nil});if e!=nil{t.Fatal(e)}
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second);defer cancel()
 defer d.Close(ctx)
 if v:=d.Dispatch(Request{Version:1,Operation:"connect",ProfileID:"../secret"});v.ErrorCode!="INVALID_PROFILE_ID"{t.Fatal(v)}
 if v:=d.Dispatch(Request{Version:1,Operation:"connect",ProfileID:strings.Repeat("a",32)});v.ErrorCode!="PROFILE_UNAVAILABLE"{t.Fatal(v)}
 if v:=d.Dispatch(Request{Version:1,Operation:"connect",ProfileID:testID});!v.Busy||v.CanConnect||v.Protection!="Unverified"{t.Fatal(v)}
 select{case <-b.started:case <-ctx.Done():t.Fatal("command not started")}
 var wg sync.WaitGroup
 for i:=0;i<20;i++{wg.Add(1);go func(){defer wg.Done();if v:=d.Dispatch(Request{Version:1,Operation:"switch",ProfileID:testID});v.ErrorCode!="OPERATION_BUSY"{t.Error(v)}}()}
 wg.Wait()
 if v:=d.Dispatch(Request{Version:1,Operation:"status"});!v.Busy{t.Fatal(v)}
 close(b.finish)
 for{v:=d.Dispatch(Request{Version:1,Operation:"status"});if !v.Busy{if v.State!="Connected"||v.Protection!="Unverified"||v.CanConnect{t.Fatal(v)};break};select{case <-ctx.Done():t.Fatal("command did not finish");case <-time.After(time.Millisecond):}}
 if e=d.Close(ctx);e!=nil{t.Fatal(e)}
 if e=d.Close(ctx);e!=nil{t.Fatal(e)}
 b.mu.Lock();calls,stops:=b.calls,b.stops;b.mu.Unlock()
 if calls!=1||stops!=1{t.Fatal(calls,stops)}
 if v:=d.Dispatch(Request{Version:1,Operation:"connect",ProfileID:testID});v.ErrorCode!="SERVICE_STOPPING"{t.Fatal(v)}
}
func TestDispatcherProtocolRejectsArbitraryInput(t *testing.T){
 called:=false
 handler:=func(Request)Response{called=true;return DevelopmentStatus()}
 for _,raw:=range []string{
  "{\"version\":1,\"operation\":\"connect\",\"profileId\":\"abc\",\"config\":\"secret\"}\n",
  "{\"version\":1,\"operation\":\"connect\",\"path\":\"C:/evil.exe\"}\n",
  "{\"version\":1,\"operation\":\"status\",\"profileId\":\"abc\"}\n",
  "{\"version\":1,\"operation\":\"status\"}{}\n",
 }{called=false;v:=HandleCommand(strings.NewReader(raw),handler);if v.ErrorCode==""||called{t.Fatal(v,called)}}
}

func TestLabStatusNeverClaimsProductionProtection(t *testing.T){
 lookup:=func(string)(lifecycle.Profile,error){return lifecycle.Profile{},errors.New("no profile")}
 for _,lab:=range []bool{false,true}{
  b:=&testBackend{state:lifecycle.Status{State:lifecycle.Connected,Engine:"AmneziaWG",Generation:3,ErrorCode:"TEST_ERROR"}}
  d,e:=newDispatcher(b,lookup,lab);if e!=nil{t.Fatal(e)}
  v:=d.Dispatch(Request{Version:Version,Operation:"status"})
  if v.LabMode!=lab||v.CanConnect||v.Protection!="Unverified"||v.Engine!="AmneziaWG"||v.Generation!=3||v.ErrorCode!="TEST_ERROR"{t.Fatal(v)}
  ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
  e=d.Close(ctx);cancel();if e!=nil{t.Fatal(e)}
 }
}

func TestRecoveryCommandAcknowledgesPreviousFailure(t *testing.T){
 b:=&testBackend{state:lifecycle.Status{State:lifecycle.Guarded,Generation:5,ErrorCode:"GUARD_POLICY_LOST"}}
 d,e:=NewDispatcher(b,func(string)(lifecycle.Profile,error){return lifecycle.Profile{},errors.New("unused")});if e!=nil{t.Fatal(e)}
 ctx,cancel:=context.WithTimeout(context.Background(),3*time.Second);defer cancel();defer d.Close(ctx)
 if v:=d.Dispatch(Request{Version:Version,Operation:"status"});v.ErrorCode!="GUARD_POLICY_LOST"||v.Busy{t.Fatal(v)}
 if v:=d.Dispatch(Request{Version:Version,Operation:"disconnect"});!v.Busy||v.ErrorCode!=""{t.Fatal("recovery command not acknowledged",v)}
 for{
  v:=d.Dispatch(Request{Version:Version,Operation:"status"})
  if !v.Busy{if v.ErrorCode!=""||v.State!="Guarded"{t.Fatal(v)};break}
  select{case <-ctx.Done():t.Fatal("recovery command timed out");case <-time.After(time.Millisecond):}
 }
}
