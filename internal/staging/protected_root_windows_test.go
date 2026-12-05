//go:build windows
package staging
import("os";"path/filepath";"testing")
func TestProtectedRoot(t *testing.T){
 parent:=t.TempDir()
 path:=filepath.Join(parent,"protected")
 r,e:=CreateProtectedRoot(path);if e!=nil{t.Fatal(e)}
 defer r.Close()
 if r.Path()!=path{t.Fatal("root identity")}
 if _,e=CreateProtectedRoot(path);e==nil{t.Fatal("existing directory taken over")}
 retired:=filepath.Join(parent,"retired")
 if e=os.Rename(path,retired);e==nil{r.Close();_ = os.Rename(retired,path);t.Fatal("leased directory renamed")}
 // Verify the denial is not merely a general rename/ACL failure. Once
 // all leases are released, the same administrator can rename the root.
 if e=Create(filepath.Join(path,"sample.dpapi"),[]byte("synthetic"));e!=nil{t.Fatal(e)}
 second,e:=OpenProtectedRoot(path);if e!=nil{t.Fatal(e)}
 second.Close();r.Close()
 if e=os.Rename(path,retired);e!=nil{t.Fatal("rename still denied after lease release",e)}
 if e=os.Rename(retired,path);e!=nil{t.Fatal("restore directory name",e)}
 if e=os.Remove(filepath.Join(path,"sample.dpapi"));e!=nil{t.Fatal(e)}
 if e=os.Remove(path);e!=nil{t.Fatal(e)}
 if _,e=OpenProtectedRoot(parent);e==nil{t.Fatal("ordinary temp directory accepted")}
 for _,p:=range []string{"C:\\", "\\\\server\\share\\folder", "C:\\folder\\..\\other", "C:\\folder:stream"}{if rootPath(p){t.Fatal("unsafe root accepted")}}
}
