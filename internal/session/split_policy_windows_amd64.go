//go:build windows && amd64

package session
import("bytes";"encoding/json";"errors";"io";"path/filepath";"securetunnel/windows/internal/staging")

type splitPolicyDisk struct{
 Version int
 Policy SplitPolicy
}
func validateSplitPolicy(p SplitPolicy)error{
 _,e:=ProvisionWithSplitPolicy(nil,nil,p);return e
}
// An administrator-controlled, create-only policy file, in its own protected
// root, not in the user's profile vault. No user-supplied path reaches SCM.
func CreateProtectedSplitPolicy(root string,p SplitPolicy)error{
 if e:=validateSplitPolicy(p);e!=nil{return e}
 lease,e:=staging.OpenProtectedRoot(root);if e!=nil{return e};defer lease.Close()
 b,e:=json.Marshal(splitPolicyDisk{Version:1,Policy:p});if e!=nil{return e}
 return staging.Create(filepath.Join(lease.Path(),"split-policy.dpapi"),b)
}
func LoadProtectedSplitPolicy(root string)(SplitPolicy,error){
 bad:=errors.New("protected split policy unavailable")
 lease,e:=staging.OpenProtectedRoot(root);if e!=nil{return SplitPolicy{},bad};defer lease.Close()
 b,e:=staging.Read(filepath.Join(lease.Path(),"split-policy.dpapi"));if e!=nil||len(b)>131072{return SplitPolicy{},bad}
 d:=json.NewDecoder(bytes.NewReader(b));d.DisallowUnknownFields()
 var disk splitPolicyDisk
 if d.Decode(&disk)!=nil||d.Decode(new(any))!=io.EOF||disk.Version!=1||validateSplitPolicy(disk.Policy)!=nil{return SplitPolicy{},bad}
 return disk.Policy,nil
}
