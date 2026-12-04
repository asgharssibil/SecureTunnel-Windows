package control

import(
 "bufio"
 "bytes"
 "encoding/binary"
 "encoding/json"
 "errors"
 "io"
)
const MaxProvisionFrame=8_000_000
// ProvisionRequest carries candidate data, never a service-side path,
// endpoint IP override, resolver, command, binary name or raw engine JSON.
type ProvisionRequest struct{
 Version int `json:"version"`
 ProfileID string `json:"profileId"`
 Protocol string `json:"protocol"`
 Original string `json:"original"`
}
func(ProvisionRequest)String()string{return "Provision request (redacted)"}
func(p ProvisionRequest)GoString()string{return p.String()}
func validateProvision(p ProvisionRequest)error{
 if p.Version!=Version||!validID(p.ProfileID)||len(p.Original)==0||len(p.Original)>MaxProvisionFrame{return errors.New("invalid provision request")}
 switch p.Protocol{case "WireGuard","AmneziaWG","vless","vmess","trojan","ss","hysteria2","tuic":return nil}
 return errors.New("unsupported provision protocol")
}
// Separate length-prefixed frame so new provisioning cannot weaken the
// existing small, status/command-only control protocol.
func ReadProvision(r io.Reader)(ProvisionRequest,error){
 bad:=errors.New("invalid provision frame")
 var hdr [4]byte
 if _,e:=io.ReadFull(r,hdr[:]);e!=nil{return ProvisionRequest{},bad}
 n:=binary.LittleEndian.Uint32(hdr[:]);if n==0||n>MaxProvisionFrame{return ProvisionRequest{},bad}
 b:=make([]byte,int(n));defer func(){for i:=range b{b[i]=0}}()
 if _,e:=io.ReadFull(r,b);e!=nil{return ProvisionRequest{},bad}
 d:=json.NewDecoder(bytes.NewReader(b));d.DisallowUnknownFields()
 var p ProvisionRequest
 if d.Decode(&p)!=nil||d.Decode(new(any))!=io.EOF||validateProvision(p)!=nil{return ProvisionRequest{},bad}
 return p,nil
}
func WriteProvision(w io.Writer,p ProvisionRequest)error{
 if e:=validateProvision(p);e!=nil{return e}
 b,e:=json.Marshal(p);if e!=nil||len(b)>MaxProvisionFrame{return errors.New("invalid provision frame")}
 defer func(){for i:=range b{b[i]=0}}()
 var hdr [4]byte;binary.LittleEndian.PutUint32(hdr[:],uint32(len(b)))
 out:=bufio.NewWriter(w);if _,e=out.Write(hdr[:]);e!=nil{return errors.New("provision write failed")}
 if _,e=out.Write(b);e!=nil{return errors.New("provision write failed")}
 if e=out.Flush();e!=nil{return errors.New("provision write failed")};return nil
}
