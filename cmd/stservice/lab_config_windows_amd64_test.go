//go:build windows && amd64

package main
import("encoding/json";"net/netip";"testing";"securetunnel/windows/internal/lifecycle")
func TestLabConfigStrictValidation(t *testing.T){
 c:=labConfig{Version:1,PlanRoot:"C:\\ST\\Plans",SessionRoot:"C:\\ST\\Sessions",JournalRoot:"C:\\ST\\Journal",WFPDLL:"C:\\ST\\Bin\\SecureTunnel.Wfp.dll",TunnelDNS:netip.MustParseAddr("192.0.2.53"),HealthServer:netip.MustParseAddrPort("192.0.2.40:443"),HealthName:"health.example.test"}
 b,e:=json.Marshal(c);if e!=nil{t.Fatal(e)}
 if _,e=decodeLabConfig(b);e!=nil{t.Fatal("valid shape rejected",e)}
 if c.killMode()!=lifecycle.Strict{t.Fatal("unsafe default")}
 split:=c;split.Mode=lifecycle.Off;split.SplitRoot="C:\\ST\\Split"
 if !validLabConfig(split)||split.killMode()!=lifecycle.Off{t.Fatal("explicit lab Off rejected")}
 if _,e=decodeLabConfig(append(b,[]byte("{}")...));e==nil{t.Fatal("trailing document accepted")}
 for _,edit:=range []func(*labConfig){
  func(c *labConfig){c.Version=2},
  func(c *labConfig){c.SessionRoot="c:\\st\\plans\\nested"},
  func(c *labConfig){c.JournalRoot="c:\\st\\PLANS"},
  func(c *labConfig){c.WFPDLL="relative.dll"},
  func(c *labConfig){c.HealthName="wrong/name"},
  func(c *labConfig){c.TunnelDNS=netip.IPv4Unspecified()},
  func(c *labConfig){c.Mode="Invalid"},
  func(c *labConfig){c.ResolverName="resolver.example.test"},
  func(c *labConfig){c.ResolverServer=netip.MustParseAddrPort("192.0.2.40:853");c.ResolverSource=netip.MustParseAddr("2001:db8::1");c.ResolverName="resolver.example.test"},
  func(c *labConfig){c.SplitRoot="C:\\ST\\Split"},
  func(c *labConfig){c.Mode=lifecycle.Off;c.SplitRoot=c.PlanRoot},
 }{
  v:=c;edit(&v);raw,_:=json.Marshal(v)
  if _,e=decodeLabConfig(raw);e==nil{t.Fatal("invalid configuration accepted")}
 }
}

func TestLabHealthServerRejectsNonRemoteDestinations(t *testing.T) {
 for _, raw := range []string{"0.0.0.0:443","127.0.0.1:443","224.0.0.1:443","[::]:443","[::1]:443","[ff02::1]:443","[::ffff:192.0.2.1]:443","[fe80::1%12]:443","[fe80::1]:443","192.0.2.1:0"} {
  if validLabHealthServer(netip.MustParseAddrPort(raw)) { t.Errorf("accepted %s",raw) }
 }
 for _, raw := range []string{"192.0.2.40:443","[2001:db8::40]:443"} {
  if !validLabHealthServer(netip.MustParseAddrPort(raw)) { t.Errorf("rejected %s",raw) }
 }
}

func TestLabExplicitResolver(t *testing.T){
 c:=labConfig{Version:1,PlanRoot:"C:\\ST\\Plans",SessionRoot:"C:\\ST\\Sessions",JournalRoot:"C:\\ST\\Journal",WFPDLL:"C:\\ST\\Bin\\SecureTunnel.Wfp.dll",TunnelDNS:netip.MustParseAddr("192.0.2.53"),HealthServer:netip.MustParseAddrPort("192.0.2.40:443"),HealthName:"health.example.test",Mode:lifecycle.Smart,ResolverServer:netip.MustParseAddrPort("192.0.2.44:853"),ResolverName:"resolver.example.test",ResolverSource:netip.MustParseAddr("192.0.2.41")}
 if !validLabConfig(c)||c.killMode()!=lifecycle.Smart{t.Fatal("valid explicit resolver rejected")}
 for _,name:=range []string{"","wrong/name","bad..test","-bad.test","bad-.test"}{v:=c;v.ResolverName=name;if validLabConfig(v){t.Fatal("bad resolver name accepted")}}
}
