//go:build windows

package engine
import("os";"os/exec";"testing";"time";"io";"strings")
func TestJobChildHelper(t *testing.T){
 if os.Getenv("ST_JOB_CHILD")!="1"{return}
 b,e:=io.ReadAll(os.Stdin);if e!=nil||string(b)!="synthetic job test"{os.Exit(4)}
 os.Stdout.WriteString("READY\n")
 time.Sleep(time.Minute);os.Exit(5)
}
func TestJobKillOnClose(t *testing.T){
 c:=exec.Command(os.Args[0],"-test.run=^TestJobChildHelper$")
 c.Env=append(os.Environ(),"ST_JOB_CHILD=1")
 out,e:=c.StdoutPipe();if e!=nil{t.Fatal(e)}
 stop,e:=startContained(c,"synthetic job test");if e!=nil{t.Fatal(e)}
 defer stop()
 ready:=make(chan bool,1);go func(){b:=make([]byte,6);_,e:=io.ReadFull(out,b);ready<-e==nil&&strings.Contains(string(b),"READY")}()
 select{case ok:=<-ready:if !ok{t.Fatal("child did not receive configuration")};case <-time.After(8*time.Second):t.Fatal("child readiness timeout")}
 // Wait before closing the job: the helper must remain alive, not exit on its own.
 done:=make(chan error,1);go func(){done<-c.Wait()}()
 select{case <-done:t.Fatal("child exited before job close");case <-time.After(250*time.Millisecond):}
 stop()
 // Windows kill-on-close may produce exit code zero; the actual criterion is
 // bounded termination of a previously live helper that otherwise sleeps 60 s.
 select{case <-done:if c.ProcessState==nil||!c.ProcessState.Exited(){t.Fatal("child termination unconfirmed")};case <-time.After(8*time.Second):_ = c.Process.Kill();t.Fatal("job close did not terminate child")}
}
