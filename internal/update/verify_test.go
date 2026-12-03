package update
import("crypto/ed25519";"crypto/rand";"crypto/sha256";"encoding/hex";"encoding/json";"strings";"testing")
func TestSignedUpdate(t *testing.T){
 pub,priv,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 data:="synthetic installer";h:=sha256.Sum256([]byte(data));m:=Manifest{"1.2.3","x64","SecureTunnel-Windows-1.2.3-x64.exe",hex.EncodeToString(h[:]),int64(len(data))}
 raw,_:=json.Marshal(m);sig:=ed25519.Sign(priv,raw)
 verified,e:=VerifyManifest(raw,sig,pub,"1.2.2","x64");if e!=nil||VerifyInstaller(verified,strings.NewReader(data))!=nil{t.Fatal("verification failed")}
 if VerifyInstaller(verified,strings.NewReader(data+"!"))==nil||VerifyInstaller(verified,strings.NewReader(strings.Repeat("a",len(data))))==nil{t.Fatal("bad installer accepted")}
 for _,v:=range []string{"1.2.3","1.3.0","1.2.03"}{if _,e:=VerifyManifest(raw,sig,pub,v,"x64");e==nil{t.Fatal("invalid version accepted")}}
 raw[0]=' ';if _,e:=VerifyManifest(raw,sig,pub,"1.2.2","x64");e==nil{t.Fatal("tampered manifest accepted")}
}
