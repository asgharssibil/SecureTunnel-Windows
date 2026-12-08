//go:build windows

package update

import("context";"testing")
func TestProtectedUpdateRejectsOrdinaryRootBeforeNetwork(t *testing.T){
 if _,p,e:=DownloadProtectedCandidate(context.Background(),"v1.2.3","1.2.2","x64",nil,t.TempDir());e==nil||p!=""{t.Fatal("unprotected update root accepted")}
}
