// Package update verifies a detached Ed25519 signature and the exact installer.
// Key enrollment, key rotation, download, Windows signing and install are separate.
package update
import("crypto/ed25519";"crypto/sha256";"crypto/subtle";"encoding/hex";"encoding/json";"errors";"io";"strconv";"strings")
type Manifest struct{
 Version string `json:"version"`
 Architecture string `json:"architecture"`
 Filename string `json:"filename"`
 SHA256 string `json:"sha256"`
 Size int64 `json:"size"`
}
func version(s string)([3]uint64,bool){
 var v [3]uint64;p:=strings.Split(s,".");if len(p)!=3{return v,false}
 for i,s:=range p{n,e:=strconv.ParseUint(s,10,32);if e!=nil||strconv.FormatUint(n,10)!=s{return v,false};v[i]=n};return v,true
}
func newerVersion(a,b [3]uint64)bool{
 for i:=0;i<3;i++{if a[i]!=b[i]{return a[i]>b[i]}}
 return false
}
func VerifyManifest(raw,sig []byte,key ed25519.PublicKey,installed,arch string)(Manifest,error){
 bad:=errors.New("untrusted or incompatible update manifest")
 if len(raw)>65536||len(key)!=ed25519.PublicKeySize||!ed25519.Verify(key,raw,sig){return Manifest{},bad}
 var m Manifest;d:=json.NewDecoder(strings.NewReader(string(raw)));d.DisallowUnknownFields()
 if d.Decode(&m)!=nil||d.Decode(new(any))!=io.EOF{return Manifest{},bad}
 a,ok:=version(m.Version);b,ok2:=version(installed);if !ok||!ok2{return Manifest{},bad}
 newer:=newerVersion(a,b)
 if !newer||m.Architecture!=arch||(arch!="x64"&&arch!="arm64")||m.Filename!="SecureTunnel-Windows-"+m.Version+"-"+arch+".exe"||m.Size<=0||m.Size>1<<30{return Manifest{},bad}
 h,e:=hex.DecodeString(m.SHA256);if e!=nil||len(h)!=sha256.Size{return Manifest{},bad}
 return m,nil
}
func VerifyInstaller(m Manifest,r io.Reader)error{
 if m.Size<=0||m.Size>1<<30{return errors.New("invalid installer size")}
 expected,e:=hex.DecodeString(m.SHA256);if e!=nil||len(expected)!=sha256.Size{return errors.New("invalid digest")}
 h:=sha256.New();n,e:=io.Copy(h,io.LimitReader(r,m.Size+1))
 if e!=nil||n!=m.Size||subtle.ConstantTimeCompare(expected,h.Sum(nil))!=1{return errors.New("installer integrity verification failed")};return nil
}
