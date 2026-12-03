//go:build windows && amd64

package engine
import("errors";"path/filepath";"securetunnel/windows/internal/profile";"securetunnel/windows/internal/staging")
// NewAmneziaWG uses the shared owned SCM lifecycle, but the actual native AWG
// DLL and its own worker, never ordinary WireGuard. The installer must own
// both paths and the staging directory. A global guard must already hold.
func NewAmneziaWG(host,hostDigest,dll,dllDigest,staged string,probe Probe,failure Failure)(*WireGuard,error){
 if probe==nil||failure==nil||!filepath.IsAbs(staged)||filepath.Dir(host)!=filepath.Dir(dll)||filepath.Base(dll)!="tunnel.dll"{return nil,errors.New("invalid AWG construction")}
 w:=&WireGuard{binary:host,digest:hostDigest,configPath:staged,probe:probe,failure:failure,serviceName:"SecureTunnelAWG",engineName:"AmneziaWG",serviceArgs:[]string{dll,dllDigest,staged}}
 w.validate=func()error{
  if e:=VerifyBinary(host,hostDigest);e!=nil{return e}
  if e:=VerifyBinary(dll,dllDigest);e!=nil{return e}
  raw,e:=staging.Read(staged);if e!=nil{return e}
  defer func(){for i:=range raw{raw[i]=0}}()
  p,e:=profile.ParseWire(string(raw),true);if e!=nil||p.Engine()!="AmneziaWG"{return errors.New("invalid AWG staged profile")}
  return nil
 }
 if e:=w.validate();e!=nil{return nil,e};return w,nil
}
