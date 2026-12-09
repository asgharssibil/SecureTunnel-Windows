// Command sthealth is an operator-hosted TLS nonce echo endpoint.
// No telemetry, client identification, public default host, or proxying.
package main
import("crypto/tls";"encoding/hex";"flag";"log";"net/http";"strings";"time")
func health(w http.ResponseWriter,r *http.Request){
 const prefix="/securetunnel-health/"
 if r.Method!="GET"||r.URL.RawQuery!=""||!strings.HasPrefix(r.URL.Path,prefix){http.NotFound(w,r);return}
 token:=strings.TrimPrefix(r.URL.Path,prefix)
 if len(token)!=32||strings.ToLower(token)!=token{http.NotFound(w,r);return}
 if _,e:=hex.DecodeString(token);e!=nil{http.NotFound(w,r);return}
 w.Header().Set("Cache-Control","no-store")
 w.Header().Set("Content-Type","text/plain")
 _,_=w.Write([]byte(token))
}
func main(){
 addr:=flag.String("listen","","explicit local TLS listen address")
 cert:=flag.String("cert","","operator TLS certificate PEM")
 key:=flag.String("key","","operator TLS private key PEM")
 flag.Parse()
 if *addr==""||*cert==""||*key==""{log.Fatal("explicit listen address and TLS certificate/key required")}
 srv:=&http.Server{Addr:*addr,Handler:http.HandlerFunc(health),ReadHeaderTimeout:3*time.Second,ReadTimeout:4*time.Second,WriteTimeout:4*time.Second,IdleTimeout:5*time.Second,MaxHeaderBytes:8192,TLSConfig:&tls.Config{MinVersion:tls.VersionTLS12}}
 if e:=srv.ListenAndServeTLS(*cert,*key);e!=nil{log.Fatal("health listener unavailable")}
}
