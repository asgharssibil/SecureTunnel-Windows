//go:build windows

package engine
import("context";"path/filepath";"errors";"os";"os/exec";"sync";"unsafe";"golang.org/x/sys/windows")
// Assign the engine to a kill-on-close job before sending configuration.
// No configuration can be processed before successful assignment. Windows
// process creation itself is not suspended; the pinned engine must read stdin
// before it starts its networking. This is not a sandbox or a WFP substitute.
func startContained(c *exec.Cmd,config string)(func(),error){
 bad:=errors.New("engine containment failed")
 job,e:=windows.CreateJobObject(nil,nil);if e!=nil{return nil,bad}
 var once sync.Once
 closeJob:=func(){once.Do(func(){_ = windows.CloseHandle(job)})}
 info:=windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
 info.BasicLimitInformation.LimitFlags=windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
 if _,e=windows.SetInformationJobObject(job,windows.JobObjectExtendedLimitInformation,uintptr(unsafe.Pointer(&info)),uint32(unsafe.Sizeof(info)));e!=nil{closeJob();return nil,bad}
 reader,writer,e:=os.Pipe();if e!=nil{closeJob();return nil,bad}
 c.Stdin=reader
 if e=c.Start();e!=nil{reader.Close();writer.Close();closeJob();return nil,bad}
 reader.Close()
 fail:=func()(func(),error){writer.Close();closeJob();_ = c.Process.Kill();_ = c.Wait();return nil,bad}
 proc,e:=windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE,false,uint32(c.Process.Pid))
 if e!=nil{return fail()}
 e=windows.AssignProcessToJobObject(job,proc);_ = windows.CloseHandle(proc)
 if e!=nil{return fail()}
 // The child owns the read end; closing the job breaks this pipe on failure.
 go func(){defer writer.Close();_,_=writer.WriteString(config)}()
 return closeJob,nil
}

// StartVMGateway runs only the pinned userspace binary, with no host TUN.
func StartVMGateway(ctx context.Context,path,digest,config string)(<-chan error,func(),error){
 if e:=VerifyBinary(path,digest);e!=nil{return nil,nil,e}
 c:=exec.CommandContext(ctx,path,"run","-c","stdin")
 c.Dir=filepath.Dir(path)
 c.Env=[]string{}
 for _,k:=range []string{"SystemRoot","WINDIR","SystemDrive","TEMP","TMP"}{if v,ok:=os.LookupEnv(k);ok{c.Env=append(c.Env,k+"="+v)}}
 closeJob,e:=startContained(c,config);if e!=nil{return nil,nil,e}
 done:=make(chan error,1)
 go func(){done<-c.Wait();closeJob()}()
 return done,closeJob,nil
}
