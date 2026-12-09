package session
import("context";"encoding/base64";"net/netip";"strings";"testing")
func TestEndpointBootstrap(t *testing.T){
 key:=base64.StdEncoding.EncodeToString(make([]byte,32))
 native:="[Interface]\nPrivateKey = "+key+"\nAddress = 10.1.0.2/32\nJc = 3\nJmin = 50\nJmax = 100\n[Peer]\nPublicKey = "+key+"\nAllowedIPs = 0.0.0.0/0\nEndpoint = VPN.Example.Test:51820\n"
 vmess:="vmess://"+base64.StdEncoding.EncodeToString([]byte("{\"add\":\"vpn.example.test\",\"port\":\"443\",\"id\":\"11111111-2222-4333-8444-555555555555\",\"tls\":\"tls\"}"))
 ss:="ss://"+base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:synthetic"))+"@vpn.example.test:8388"
 for _,x:=range []struct{proto,raw string;port uint16}{
  {"AmneziaWG",native,51820},{"WireGuard",strings.ReplaceAll(native,"Jc = 3\nJmin = 50\nJmax = 100\n",""),51820},
  {"vless","vless://11111111-2222-4333-8444-555555555555@vpn.example.test:443?security=tls&sni=other.example.test",443},
  {"trojan","trojan://synthetic@vpn.example.test:443?sni=other.example.test",443},
  {"vmess",vmess,443},{"ss",ss,8388},{"hysteria2","hy2://synthetic@vpn.example.test",443},
  {"tuic","tuic://11111111-2222-4333-8444-555555555555:synthetic@vpn.example.test:443",443},
 }{
  t.Run(x.proto,func(t *testing.T){
   spec,e:=CandidateEndpoint(x.proto,x.raw);if e!=nil||spec.Host!="vpn.example.test"||spec.Port!=x.port{t.Fatal("endpoint mismatch",e)}
   calls:=0
   b,e:=NewEndpointBootstrap(netip.MustParseAddr("192.0.2.53"),func(_ context.Context,host string)([]netip.Addr,error){
    calls++;if host!="vpn.example.test"{t.Fatal("wrong DNS target")}
    return []netip.Addr{netip.MustParseAddr("2001:db8::1"),netip.MustParseAddr("192.0.2.10")},nil
   });if e!=nil{t.Fatal(e)}
   ip,dns,e:=b(context.Background(),x.proto,x.raw);if e!=nil||calls!=1||ip.String()!="192.0.2.10"{t.Fatal("resolution failed",e)}
   p,e:=Compile("0123456789abcdef0123456789abcdef",x.proto,x.raw,ip,dns);if e!=nil||p.Endpoint().Port()!=x.port{t.Fatal("resolved plan rejected",e)}
   if x.proto=="AmneziaWG"&&(!strings.Contains(p.config,"Jc = 3")||!strings.Contains(p.original,"VPN.Example.Test:51820")){t.Fatal("AWG original/extension lost")}
  })
 }
}
func TestBootstrapRejectsBeforeLookup(t *testing.T){
 calls:=0
 b,e:=NewEndpointBootstrap(netip.MustParseAddr("192.0.2.53"),func(context.Context,string)([]netip.Addr,error){calls++;return nil,nil});if e!=nil{t.Fatal(e)}
 for _,raw:=range []string{"trojan://synthetic@example.test:443?allowInsecure=1","trojan://synthetic@127.0.0.1:443","trojan://synthetic@bad..test:443","trojan://synthetic@example.test:0"}{
  if _,_,e=b(context.Background(),"trojan",raw);e==nil{t.Fatal("invalid candidate accepted")}
 }
 ip,_,e:=b(context.Background(),"ss","ss://aes-256-gcm:synthetic@192.0.2.10:443")
 if e!=nil||ip.String()!="192.0.2.10"||calls!=0{t.Fatal("unexpected DNS lookup",e)}
 b,e=NewEndpointBootstrap(netip.MustParseAddr("192.0.2.53"),nil);if e!=nil{t.Fatal(e)}
 if _,_,e=b(context.Background(),"trojan","trojan://synthetic@example.test:443");e==nil{t.Fatal("hostname resolved without trusted resolver")}
}

func TestBootstrapCanceledContext(t *testing.T){
 dns:=netip.MustParseAddr("192.0.2.53")
 ctx,cancel:=context.WithCancel(context.Background())
 calls:=0
 b,e:=NewEndpointBootstrap(dns,func(context.Context,string)([]netip.Addr,error){
  calls++;cancel();return []netip.Addr{netip.MustParseAddr("192.0.2.10")},nil
 });if e!=nil{t.Fatal(e)}
 ip,d,e:=b(ctx,"trojan","trojan://synthetic@vpn.example.test:443")
 if e==nil||ip.IsValid()||d.IsValid()||calls!=1{t.Fatal("canceled lookup returned usable result")}
 ip,d,e=b(ctx,"trojan","trojan://synthetic@192.0.2.10:443")
 if e==nil||ip.IsValid()||d.IsValid()||calls!=1{t.Fatal("canceled numeric bootstrap accepted")}
}
