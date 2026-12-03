//go:build windows

package storage
import("bytes";"testing")
func TestWireGuardNamedDPAPI(t *testing.T){
 data:=[]byte("synthetic config")
 enc,e:=ProtectWireGuard(data);if e!=nil{t.Fatal(e)}
 got,e:=UnprotectWireGuard(enc);if e!=nil||!bytes.Equal(got,data){t.Fatal("named DPAPI failed",e)}
 other,e:=ProtectMachine(data);if e!=nil{t.Fatal(e)}
 if _,e=UnprotectWireGuard(other);e==nil{t.Fatal("unnamed data accepted")}
}
