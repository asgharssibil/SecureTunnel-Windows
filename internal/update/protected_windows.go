//go:build windows

package update

import(
 "context"
 "crypto/ed25519"
 "securetunnel/windows/internal/staging"
)

// DownloadProtectedCandidate pins the entire protected directory ancestry
// before any file is created. The caller still needs an enrolled publisher
// key and an independently qualified installation/rollback mechanism.
// Do not launch the returned file without revalidation at execution time.
func DownloadProtectedCandidate(ctx context.Context,tag,installed,arch string,key ed25519.PublicKey,root string)(Manifest,string,error){
 lease,e:=staging.OpenProtectedRoot(root);if e!=nil{return Manifest{},"",errDownload}
 defer lease.Close()
 return DownloadCandidate(ctx,tag,installed,arch,key,lease.Path())
}
