package update

import(
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "os"
 "path/filepath"
 "sync/atomic"
 "testing"
)
func TestDownloadSignedCandidate(t *testing.T){
 pub,priv,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 data:=[]byte("synthetic signed installer")
 h:=sha256.Sum256(data);m:=Manifest{"1.2.3","x64","SecureTunnel-Windows-1.2.3-x64.exe",hex.EncodeToString(h[:]),int64(len(data))}
 raw,_:=json.Marshal(m);sig:=ed25519.Sign(priv,raw)
 for _,tc:=range []struct{name string;badSig,badFile,existing bool;wantCalls int32}{
  {"success",false,false,false,1},
  {"signature",true,false,false,0},
  {"tampered",false,true,false,1},
  {"existing",false,false,true,0},
 }{t.Run(tc.name,func(t *testing.T){
  var calls atomic.Int32
  srv:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
   switch r.URL.Path{
   case "/v1.2.3/update-x64.json":_,_=w.Write(raw)
   case "/v1.2.3/update-x64.json.sig":v:=append([]byte(nil),sig...);if tc.badSig{v[0]^=1};_,_=w.Write(v)
   case "/v1.2.3/"+m.Filename:calls.Add(1);v:=append([]byte(nil),data...);if tc.badFile{v[0]^=1};_,_=w.Write(v)
   default:http.NotFound(w,r)
   }
  }));defer srv.Close()
  root:=t.TempDir();path:=filepath.Join(root,m.Filename)
  if tc.existing{if e:=os.WriteFile(path,[]byte("keep"),0600);e!=nil{t.Fatal(e)}}
  got,file,e:=downloadCandidate(context.Background(),srv.Client(),srv.URL+"/","v1.2.3","1.2.2","x64",pub,root)
  if tc.badSig||tc.badFile||tc.existing{
   if e==nil||file!=""{t.Fatal("untrusted candidate returned")}
   if tc.existing{b,e:=os.ReadFile(path);if e!=nil||string(b)!="keep"{t.Fatal("existing file changed")}}else if _,e=os.Stat(path);!os.IsNotExist(e){t.Fatal("partial candidate retained")}
  }else{
   if e!=nil||got!=m||file!=path{t.Fatal("signed candidate rejected",e)}
   b,e:=os.ReadFile(file);if e!=nil||string(b)!=string(data){t.Fatal("wrong bytes")}
  }
  if calls.Load()!=tc.wantCalls{t.Fatal("incorrect installer fetch count")}
  files,e:=os.ReadDir(root);if e!=nil{t.Fatal(e)};for _,f:=range files{if f.Name()!=m.Filename{t.Fatal("partial staging file remained")}}
 })}
}

func TestDownloadCanceledBeforeNetwork(t *testing.T){
 pub,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 var calls atomic.Int32
 client:=&http.Client{Transport:countingUpdateTransport{calls:&calls}}
 _,file,e:=downloadCandidate(ctx,client,"https://example.invalid/","v1.2.3","1.2.2","x64",pub,t.TempDir())
 if e==nil||file!=""||calls.Load()!=0{t.Fatal("canceled update reached transport or returned candidate")}
}
type countingUpdateTransport struct{calls *atomic.Int32}
func (t countingUpdateTransport) RoundTrip(r *http.Request)(*http.Response,error){
 t.calls.Add(1)
 return nil,context.Canceled
}

func TestDownloadInstalledTagBeforeNetwork(t *testing.T){
 pub,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 var calls atomic.Int32
 client:=&http.Client{Transport:countingUpdateTransport{calls:&calls}}
 _,file,e:=downloadCandidate(context.Background(),client,"https://example.invalid/","v1.2.3","1.2.3","x64",pub,t.TempDir())
 if e==nil||file!=""||calls.Load()!=0{t.Fatal("installed tag reached transport or returned candidate")}
}

func TestDownloadOlderTagBeforeNetwork(t *testing.T){
 pub,_,e:=ed25519.GenerateKey(rand.Reader);if e!=nil{t.Fatal(e)}
 for _,tag:=range []string{"v1.9.99","v2.0.9","v2.1.9"}{t.Run(tag,func(t *testing.T){
  var calls atomic.Int32
  client:=&http.Client{Transport:countingUpdateTransport{calls:&calls}}
  _,file,e:=downloadCandidate(context.Background(),client,"https://example.invalid/",tag,"2.1.10","x64",pub,t.TempDir())
  if e==nil||file!=""||calls.Load()!=0{t.Fatal("older tag reached transport or returned candidate")}
 })}
}
