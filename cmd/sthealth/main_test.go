package main
import("net/http";"net/http/httptest";"testing")
func TestHealthEcho(t *testing.T){
 token:="0123456789abcdef0123456789abcdef"
 for _,v:=range []struct{method,path string;status int}{{"GET","/securetunnel-health/"+token,200},{"POST","/securetunnel-health/"+token,404},{"GET","/securetunnel-health/"+token+"?x=1",404},{"GET","/securetunnel-health/invalid",404}}{
  w:=httptest.NewRecorder();health(w,httptest.NewRequest(v.method,v.path,nil))
  if w.Code!=v.status{t.Fatal(w.Code)}
  if v.status==http.StatusOK&&(w.Body.String()!=token||w.Header().Get("Cache-Control")!="no-store"){t.Fatal("invalid health reply")}
 }
}
