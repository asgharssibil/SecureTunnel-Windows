package engine
import("crypto/sha256";"encoding/hex";"os";"path/filepath";"testing";"context";"strings";"time")
func TestVerifyBinary(t *testing.T){
 p:=filepath.Join(t.TempDir(),"engine.exe");b:=[]byte("synthetic binary");if e:=os.WriteFile(p,b,0600);e!=nil{t.Fatal(e)}
 h:=sha256.Sum256(b);d:=hex.EncodeToString(h[:])
 if e:=VerifyBinary(p,d);e!=nil{t.Fatal(e)}
 if VerifyBinary(p,strings.Repeat("0",64))==nil||VerifyBinary("engine.exe",d)==nil{t.Fatal("untrusted path accepted")}
 if e:=os.WriteFile(p,[]byte("modified"),0600);e!=nil{t.Fatal(e)}
 if VerifyBinary(p,d)==nil{t.Fatal("modified file accepted")}
}
func TestUpstreamSingBoxCheck(t *testing.T){
 p:=os.Getenv("ST_TEST_SING_BOX");if p==""{t.Skip("pinned upstream binary not supplied")}
 h:=os.Getenv("ST_TEST_SING_BOX_SHA256")
 // Synthetic validation only: no traffic, no real peer, no tunnel creation.
 s,e:=NewSingBox(p,h,`{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"direct"}]}`,func(context.Context,uint64)error{return nil},func(uint64){})
 if e!=nil{t.Fatal(e)};ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
 if e=s.Check(ctx);e!=nil{t.Fatal(e)}
}
