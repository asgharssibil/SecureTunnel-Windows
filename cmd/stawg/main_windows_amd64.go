//go:build windows && amd64

// Dedicated SCM worker for the actual AmneziaWG DLL. No network operations
// are exposed to the desktop or accepted on a public control endpoint.
package main
import("os";"path/filepath";"golang.org/x/sys/windows";"securetunnel/windows/internal/engine";"securetunnel/windows/internal/staging")
func main(){
 if len(os.Args)!=4{os.Exit(2)}
 exe,e:=os.Executable();if e!=nil||filepath.Dir(exe)!=filepath.Dir(os.Args[1])||filepath.Base(os.Args[1])!="tunnel.dll"{os.Exit(2)}
 // Limit implicit DLL loading to the application and system directories.
 if e=windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_APPLICATION_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32);e!=nil{os.Exit(2)}
 raw,e:=staging.Read(os.Args[3]);if e!=nil{os.Exit(3)}
 err:=engine.RunAmneziaService(os.Args[1],os.Args[2],string(raw))
 for i:=range raw{raw[i]=0}
 if err!=nil{os.Exit(4)}
}
