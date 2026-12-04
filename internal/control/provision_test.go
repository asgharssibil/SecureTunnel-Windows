package control
import("bytes";"encoding/binary";"fmt";"strings";"testing")
func TestProvisionFrame(t *testing.T){
 p:=ProvisionRequest{Version:1,ProfileID:"0123456789abcdef0123456789abcdef",Protocol:"trojan",Original:"trojan://synthetic-secret@example.test:443"}
 var b bytes.Buffer
 if e:=WriteProvision(&b,p);e!=nil{t.Fatal(e)}
 q,e:=ReadProvision(&b);if e!=nil||q!=p{t.Fatal("roundtrip",e)}
 if strings.Contains(fmt.Sprintf("%v %#v",q,q),"synthetic-secret"){t.Fatal("credential disclosure")}
 for _,raw:=range []string{
  `{"version":1,"profileId":"0123456789abcdef0123456789abcdef","protocol":"trojan","original":"synthetic","path":"C:/unsafe"}`,
  `{"version":1,"profileId":"0123456789abcdef0123456789abcdef","protocol":"trojan","original":"synthetic","resolved":"192.0.2.1"}`,
  `{"version":1,"profileId":"../bad","protocol":"trojan","original":"synthetic"}`,
  `{"version":1,"profileId":"0123456789abcdef0123456789abcdef","protocol":"sing-box JSON","original":"synthetic"}`,
 }{
  b.Reset();_ = binary.Write(&b,binary.LittleEndian,uint32(len(raw)));b.WriteString(raw)
  if _,e=ReadProvision(&b);e==nil{t.Fatal("unsafe request accepted")}
 }
 b.Reset();_=binary.Write(&b,binary.LittleEndian,uint32(MaxProvisionFrame+1))
 if _,e=ReadProvision(&b);e==nil{t.Fatal("oversize frame accepted")}
}
