package engine

import(
 "context"
 "encoding/json"
 "errors"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "sync"
 "time"
 "securetunnel/windows/internal/lifecycle"
)
// Probe must verify the data path and policy, not merely a listening port.
// Failure callback must enqueue lifecycle events without waiting on Stop.
type Probe func(context.Context,uint64)error
type Failure func(uint64)
type SingBox struct{
 path,digest,config string
 probe Probe
 failure Failure
 mu sync.Mutex
 cmd *exec.Cmd
 done chan struct{}
 generation uint64
 stopping bool
 containment func()
}
// NewSingBox accepts only a configuration produced by a trusted policy compiler.
// Do not forward arbitrary imported JSON to this privileged adapter.
func NewSingBox(path,digest,compiled string,probe Probe,failed Failure)(*SingBox,error){
 if !filepath.IsAbs(path)||len(compiled)==0||len(compiled)>8_000_000||!json.Valid([]byte(compiled))||probe==nil||failed==nil{return nil,errors.New("invalid engine construction")}
 if err:=VerifyBinary(path,digest);err!=nil{return nil,err}
 return &SingBox{path:path,digest:digest,config:compiled,probe:probe,failure:failed},nil
}
func(s *SingBox) command(ctx context.Context,verb string)*exec.Cmd{
 var c *exec.Cmd
 if ctx==nil{c=exec.Command(s.path,verb,"-c","stdin")}else{c=exec.CommandContext(ctx,s.path,verb,"-c","stdin")}
 c.Dir=filepath.Dir(s.path)
 c.Stdin=strings.NewReader(s.config)
 c.Stdout=io.Discard;c.Stderr=io.Discard
 // Never inherit proxy variables or provider credentials. Keep Windows
 // system paths required by native networking, not user PATH entries.
 c.Env=[]string{}
 for _,k:=range []string{"SystemRoot","WINDIR","SystemDrive","TEMP","TMP"}{if v,ok:=os.LookupEnv(k);ok{c.Env=append(c.Env,k+"="+v)}}
 c.WaitDelay=2*time.Second
 return c
}
func(s *SingBox) Check(ctx context.Context)error{
 if err:=VerifyBinary(s.path,s.digest);err!=nil{return err}
 if e:=s.command(ctx,"check").Run();e!=nil{return errors.New("sing-box rejected configuration")}
 return nil
}
func(s *SingBox) Start(ctx context.Context,p lifecycle.Profile,g uint64)error{
 if p.Engine!="sing-box"||g==0{return errors.New("invalid sing-box session")}
 s.mu.Lock();defer s.mu.Unlock()
 if s.cmd!=nil{return errors.New("engine already started")}
 if e:=s.Check(ctx);e!=nil{return e}
 if e:=ctx.Err();e!=nil{return errors.New("engine start canceled")}
 // No CommandContext here: the lifecycle start context ends after startup.
 c:=s.command(nil,"run")
 closeJob,e:=startContained(c,s.config);if e!=nil{return errors.New("engine containment or start failed")}
 s.containment=closeJob
 s.cmd=c;s.done=make(chan struct{});s.generation=g;s.stopping=false
 done:=s.done
 go func(){
  _=c.Wait()
  closeJob()
  s.mu.Lock();expected:=s.stopping;close(done);s.mu.Unlock()
  if !expected{s.failure(g)}
 }()
 return nil
}
func(s *SingBox) Verify(ctx context.Context)error{
 s.mu.Lock();done,g:=s.done,s.generation;s.mu.Unlock()
 if done==nil{return errors.New("engine not started")}
 select{case <-done:return errors.New("engine exited");default:}
 // Cancel a cooperative probe immediately when the process exits.
 probeCtx,cancel:=context.WithCancel(ctx);defer cancel()
 watcher:=make(chan struct{});defer close(watcher)
 go func(){select{case <-done:cancel();case <-watcher:}}()
 e:=s.probe(probeCtx,g)
 select{case <-done:return errors.New("engine exited during verification");default:}
 if e!=nil{return errors.New("data path unverified")}
 select{case <-done:return errors.New("engine exited");default:return nil}
}
func(s *SingBox) Stop(ctx context.Context)error{
 s.mu.Lock()
 if s.cmd==nil{s.mu.Unlock();return nil}
 s.stopping=true;c,done,closeJob:=s.cmd,s.done,s.containment
 s.mu.Unlock()
 // Close the job before killing the root. Graceful native teardown and
 // independent route cleanup still need integration.
 select{case <-done:default:closeJob();_=c.Process.Kill()}
 select{
 case <-done:
  s.mu.Lock();if s.cmd==c{s.cmd=nil;s.done=nil;s.containment=nil};s.mu.Unlock();return nil
 case <-ctx.Done():return errors.New("engine stop not confirmed")
 }
}
var _ lifecycle.Engine=(*SingBox)(nil)
