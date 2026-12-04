//go:build windows && amd64

package session
import("bytes";"net/netip";"os";"path/filepath";"testing")
func TestProtectedRegistry(t *testing.T){
 root:=t.TempDir()
 entry:=RegistryEntry{ID:id,Protocol:"trojan",Original:"trojan://synthetic-secret@example.test:443",Resolved:netip.MustParseAddr("192.0.2.10"),DNS:netip.MustParseAddr("192.0.2.53")}
 if e:=CreateRegistry(root,[]RegistryEntry{entry,entry});e==nil{t.Fatal("duplicate accepted")}
 if e:=CreateRegistry(root,[]RegistryEntry{entry});e!=nil{t.Fatal(e)}
 if e:=CreateRegistry(root,[]RegistryEntry{entry});e==nil{t.Fatal("registry overwritten")}
 p,e:=LoadRegistry(root);if e!=nil||len(p)!=1||p[0].Target().ID!=id{t.Fatal("registry roundtrip",e)}
 path:=filepath.Join(root,"session-registry.dpapi")
 b,e:=os.ReadFile(path);if e!=nil||len(b)==0||bytes.Contains(b,[]byte("synthetic-secret")){t.Fatal("registry ciphertext invalid",e)}
 b[len(b)/2]^=1
 if e=os.WriteFile(path,b,0600);e!=nil{t.Fatal(e)}
 if _,e=LoadRegistry(root);e==nil{t.Fatal("tampered registry accepted")}
}
