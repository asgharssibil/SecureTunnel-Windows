//go:build !windows

package engine
import("os/exec";"sync")
// Non-Windows is for portable development tests only.
func startContained(c *exec.Cmd,_ string)(func(),error){
 if e:=c.Start();e!=nil{return nil,e}
 var once sync.Once
 return func(){once.Do(func(){_ = c.Process.Kill()})},nil
}
