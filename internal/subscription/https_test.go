package subscription

import (
 "context"
 "encoding/base64"
 "io"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
)

func TestSubscriptionHTTPS(t *testing.T) {
 const data=`{"dns":{"servers":[]},"route":{"final":"direct"},"outbounds":[{"type":"direct"},{"type":"shadowsocks","server":"vpn.example.net","server_port":444,"method":"aes-256-gcm","password":"testing"}]}`
 server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  if r.URL.RawQuery!="token=fixture"{http.Error(w,"bad token",401);return}
  switch r.URL.Path {
  case "/raw": io.WriteString(w,data)
  case "/base64": io.WriteString(w,base64.StdEncoding.EncodeToString([]byte(data)))
  case "/redirect": http.Redirect(w,r,"/raw?token=fixture",302)
  case "/malformed": io.WriteString(w,`{"outbounds":`)
  }
 }))
 defer server.Close()
 for _,path:=range []string{"raw","base64","redirect","malformed"} {
  r,e:=fetch(context.Background(),server.URL+"/"+path+"?token=fixture#label",server.Client().Transport)
  if path=="raw"||path=="base64" {
   if e!=nil||len(r.Candidates)!=1||r.Candidates[0].Protocol()!="ss"||r.Skipped!=1{t.Fatal("subscription rejected",path)}
  }else if e==nil||strings.Contains(e.Error(),"fixture"){t.Fatal("unsafe subscription result",path)}
 }
}
