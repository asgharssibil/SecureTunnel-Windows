package subscription
import "testing"
func TestSubscriptionDisplayFragment(t *testing.T){
 u,e:=SourceURL("https://example.test:2096/sub/path?key=synthetic#profile%20name")
 if e!=nil||u.String()!="https://example.test:2096/sub/path?key=synthetic"{t.Fatal("fragment not removed",e)}
 for _,s:=range []string{"http://example.test/sub#name","https://user:secret@example.test/sub#name","https://example.test:0/sub#name"}{if _,e=SourceURL(s);e==nil{t.Fatal("invalid source accepted")}}
}
