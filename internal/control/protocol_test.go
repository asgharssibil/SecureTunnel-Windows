package control
import("strings";"testing")
func TestDevelopmentStatus(t *testing.T){
 s:=Handle(strings.NewReader("{\"version\":1,\"operation\":\"status\"}\n"),DevelopmentStatus)
 if s.CanConnect||s.State!="Disconnected"||s.Protection!="Not implemented"{t.Fatal(s)}
}
func TestControlRejectsPrivilegedRequests(t *testing.T){
 for _,s:=range []string{"{\"version\":1,\"operation\":\"connect\"}\n","{\"version\":1,\"operation\":\"status\",\"path\":\"secret\"}\n","{\"version\":2,\"operation\":\"status\"}\n",strings.Repeat("a",MaxFrame+1)+"\n","{\"version\":1,\"operation\":\"status\"}{}\n"}{
  x:=Handle(strings.NewReader(s),DevelopmentStatus);if x.ErrorCode==""||x.CanConnect||strings.Contains(x.ErrorCode,"secret"){t.Fatal(x)}
 }
}
