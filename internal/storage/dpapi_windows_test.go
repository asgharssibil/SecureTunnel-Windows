//go:build windows

package storage
import("bytes";"testing")
func TestDPAPI(t *testing.T){
 data:=[]byte("synthetic configuration")
 encrypted,e:=Protect(data);if e!=nil{t.Fatal(e)}
 if bytes.Contains(encrypted,data){t.Fatal("plaintext found")}
 decrypted,e:=Unprotect(encrypted);if e!=nil||!bytes.Equal(decrypted,data){t.Fatal("DPAPI roundtrip failed")}
 encrypted[len(encrypted)/2]^=1
 if _,e=Unprotect(encrypted);e==nil{t.Fatal("tampered DPAPI data accepted")}
}
