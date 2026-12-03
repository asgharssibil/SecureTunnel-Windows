// Package engine contains development adapters for verified, installer-owned binaries.
package engine
import("crypto/sha256";"crypto/subtle";"encoding/hex";"errors";"io";"os";"path/filepath")
// VerifyBinary checks bytes, not publisher identity. Paths and digests must come
// from a trusted installed manifest, never from imported profiles or IPC.
// The installer must ensure the entire directory is administrator-write-only
// and reject reparse points; this check alone does not close a path-swap race.
func VerifyBinary(path,digest string)error{
 bad:=errors.New("engine binary integrity check failed")
 if !filepath.IsAbs(path)||filepath.Clean(path)!=path{return bad}
 want,e:=hex.DecodeString(digest);if e!=nil||len(want)!=sha256.Size{return bad}
 info,e:=os.Lstat(path);if e!=nil||!info.Mode().IsRegular()||info.Size()<=0||info.Size()>1<<30{return bad}
 f,e:=os.Open(path);if e!=nil{return bad};defer f.Close()
 h:=sha256.New();n,e:=io.Copy(h,io.LimitReader(f,(1<<30)+1))
 if e!=nil||n!=info.Size()||subtle.ConstantTimeCompare(want,h.Sum(nil))!=1{return bad};return nil
}
