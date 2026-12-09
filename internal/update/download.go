package update

import(
 "context"
 "crypto/ed25519"
 "crypto/tls"
 "errors"
 "io"
 "net/http"
 "net/url"
 "os"
 "path/filepath"
 "strings"
 "time"
)

const githubReleaseBase="https://github.com/asgharssibil/SecureTunnel-Windows/releases/download/"
var errDownload=errors.New("update download or authentication failed")

// The caller must supply a trusted, installer-enrolled public key and
// protected staging root. This function never launches an executable,
// activates a service, follows a manifest-provided URL or chooses a key.
// There is no production signing key or public release enrolled yet.
func DownloadCandidate(ctx context.Context,tag,installed,arch string,key ed25519.PublicKey,root string)(Manifest,string,error){
 transport:=&http.Transport{TLSClientConfig:&tls.Config{MinVersion:tls.VersionTLS12},Proxy:nil,ResponseHeaderTimeout:15*time.Second,MaxResponseHeaderBytes:32768,DisableCompression:true}
 defer transport.CloseIdleConnections()
 client:=&http.Client{Transport:transport,Timeout:3*time.Minute,CheckRedirect:func(req *http.Request,via []*http.Request)error{
  u:=req.URL
  if len(via)>4||u.Scheme!="https"||u.User!=nil||u.Port()!=""||u.Fragment!=""||(u.Hostname()!="release-assets.githubusercontent.com"&&u.Hostname()!="objects.githubusercontent.com"){return errDownload}
  return nil
 }}
 return downloadCandidate(ctx,client,githubReleaseBase,tag,installed,arch,key,root)
}
func readAsset(ctx context.Context,c *http.Client,uri string,max int64)([]byte,error){
 r,e:=openAsset(ctx,c,uri);if e!=nil{return nil,e};defer r.Close()
 b,e:=io.ReadAll(io.LimitReader(r,max+1));if e!=nil||int64(len(b))>max{return nil,errDownload}
 return b,nil
}
func openAsset(ctx context.Context,c *http.Client,uri string)(io.ReadCloser,error){
 u,e:=url.Parse(uri);if e!=nil||u.Scheme!="https"||u.User!=nil||u.Host==""{return nil,errDownload}
 req,e:=http.NewRequestWithContext(ctx,http.MethodGet,uri,nil);if e!=nil{return nil,errDownload}
 req.Header.Set("Accept-Encoding","identity")
 r,e:=c.Do(req);if e!=nil{return nil,errDownload}
 if r.StatusCode!=http.StatusOK||(r.Header.Get("Content-Encoding")!=""&&r.Header.Get("Content-Encoding")!="identity"){r.Body.Close();return nil,errDownload}
 return r.Body,nil
}
func downloadCandidate(ctx context.Context,c *http.Client,base,tag,installed,arch string,key ed25519.PublicKey,root string)(Manifest,string,error){
 fail:=func()(Manifest,string,error){return Manifest{},"",errDownload}
 if !strings.HasPrefix(tag,"v")||len(tag)>40||len(key)!=ed25519.PublicKeySize||!filepath.IsAbs(root)||filepath.Clean(root)!=root||(arch!="x64"&&arch!="arm64"){return fail()}
 if _,ok:=version(tag[1:]);!ok{return fail()}
 if _,ok:=version(installed);!ok{return fail()}
 // Reject the installed tag before any network access; the signed manifest
 // still independently enforces the full version ordering.
 if tag[1:]==installed{return fail()}
 if ctx.Err()!=nil{return fail()}
 info,e:=os.Lstat(root);if e!=nil||!info.IsDir()||info.Mode()&os.ModeSymlink!=0{return fail()}
 prefix:=base+tag+"/"
 raw,e:=readAsset(ctx,c,prefix+"update-"+arch+".json",65536);if e!=nil{return fail()}
 sig,e:=readAsset(ctx,c,prefix+"update-"+arch+".json.sig",ed25519.SignatureSize);if e!=nil||len(sig)!=ed25519.SignatureSize{return fail()}
 m,e:=VerifyManifest(raw,sig,key,installed,arch);if e!=nil||m.Version!=tag[1:]{return fail()}
 // No attacker-chosen filenames or overwrite. A partial candidate is
 // never returned. Use a distinct protected root, not Downloads or temp.
 path:=filepath.Join(root,m.Filename)
 // Check before fetching large assets; the final link is still create-only
 // and fails if another writer races this check.
 if _,e=os.Lstat(path);!os.IsNotExist(e){return fail()}
 f,e:=os.CreateTemp(root,"update-*.partial");if e!=nil{return fail()}
 tmp:=f.Name();defer func(){_ = f.Close();_ = os.Remove(tmp)}()
 body,e:=openAsset(ctx,c,prefix+m.Filename);if e!=nil{return fail()};defer body.Close()
 if e=VerifyInstaller(m,io.TeeReader(body,f));e!=nil{return fail()}
 if e=f.Sync();e!=nil{return fail()}
 if e=f.Close();e!=nil{return fail()}
 if ctx.Err()!=nil{return fail()}
 // Publish only verified bytes, atomically and without overwriting an
 // existing file. Same-volume NTFS hard link; unsupported filesystems
 // fail safely. The temporary link is then removed.
 if e=os.Link(tmp,path);e!=nil{return fail()}
 if e=os.Remove(tmp);e!=nil{_ = os.Remove(path);return fail()}
 return m,path,nil
}
