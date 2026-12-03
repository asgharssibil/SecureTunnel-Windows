//go:build windows

package vault
import("context";"os";"path/filepath";"strings";"testing";"time";"securetunnel/windows/internal/subscription")
func TestVaultRoundTrip(t *testing.T){
 dir:=t.TempDir();v,e:=New(dir);if e!=nil{t.Fatal(e)}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 const raw="vless://synthetic-secret@vpn.example.test:443?security=tls"
 result,e:=subscription.Parse(raw);if e!=nil{t.Fatal(e)}
 n,e:=v.Import(ctx,result);if e!=nil||n!=1{t.Fatal("import",e,n)}
 n,e=v.Import(ctx,result);if e!=nil||n!=0{t.Fatal("duplicate import",e,n)}
 b,e:=os.ReadFile(filepath.Join(dir,"profiles.dpapi"));if e!=nil||strings.Contains(string(b),"synthetic-secret"){t.Fatal("vault is not encrypted")}
 v2,e:=New(dir);if e!=nil{t.Fatal(e)}
 list,e:=v2.List(ctx);if e!=nil||len(list)!=1||list[0].Protocol!="vless"{t.Fatal("list",e)}
 if e=v2.Delete(ctx,list[0].ID);e!=nil{t.Fatal(e)}
 list,e=v.List(ctx);if e!=nil||len(list)!=0{t.Fatal("delete",e)}
}
func TestVaultTampering(t *testing.T){
 dir:=t.TempDir();v,e:=New(dir);if e!=nil{t.Fatal(e)}
 ctx:=context.Background();r,e:=subscription.Parse("trojan://synthetic@vpn.example.test:443");if e!=nil{t.Fatal(e)}
 if _,e=v.Import(ctx,r);e!=nil{t.Fatal(e)}
 p:=filepath.Join(dir,"profiles.dpapi");b,e:=os.ReadFile(p);if e!=nil{t.Fatal(e)}
 b[len(b)/2]^=1;if e=os.WriteFile(p,b,0600);e!=nil{t.Fatal(e)}
 if _,e=v.List(ctx);e==nil{t.Fatal("tampering accepted")}
 if _,e=v.Import(ctx,r);e==nil{t.Fatal("corrupt vault overwritten")}
}
