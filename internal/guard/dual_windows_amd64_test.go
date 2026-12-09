//go:build windows && amd64
package guard
import("context";"net";"net/netip";"os";"path/filepath";"testing";"time";"securetunnel/windows/internal/lifecycle")
func TestNativeDualGuard(t *testing.T){
 dll,digest:=os.Getenv("ST_TEST_WFP_DLL"),os.Getenv("ST_TEST_WFP_SHA256")
 if dll==""||digest==""{t.Skip("native DLL unavailable")}
 scope,e:=os.Executable();if e!=nil{t.Fatal(e)}
 path:=filepath.Join(t.TempDir(),"wfp-policy-v2.dpapi")
 k,e:=CreateDualJournal(path,scope);if e!=nil{t.Fatal(e)}
 if read,e:=ReadDualJournal(path,scope);e!=nil||read!=k{t.Fatal("V2 journal mismatch",e)}
 tcp,e:=net.Listen("tcp4","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer tcp.Close()
 addr:=netip.MustParseAddrPort(tcp.Addr().String())
 udp,e:=net.ListenUDP("udp4",net.UDPAddrFromAddrPort(addr));if e!=nil{t.Fatal(e)};defer udp.Close()
 var loop Identity
 for _,i:=range mustInterfaces(t){if i.Flags&net.FlagLoopback!=0{loop,e=Interface(uint32(i.Index));if e==nil{break}}}
 if loop.LUID==0{t.Fatal("no loopback identity")}
 resolutions:=0
 ep:=func(context.Context,lifecycle.Profile)(*DualEndpoint,error){resolutions++;return &DualEndpoint{Address:addr,Transports:TransportTCP|TransportUDP,Physical:loop},nil}
 // Use a distinct live interface for the tunnel identity. The loopback
 // endpoint remains executable-scoped; this is not a real tunnel test.
 var tunnel Identity
 for _,i:=range mustInterfaces(t){
  if i.Flags&net.FlagLoopback!=0{continue}
  candidate,err:=Interface(uint32(i.Index))
  if err==nil&&candidate.LUID!=0&&candidate.LUID!=loop.LUID{tunnel=candidate;break}
 }
 if tunnel.LUID==0{t.Fatal("no distinct live interface for dual guard fixture")}
 selected:=loop
 tun:=func(context.Context,lifecycle.Profile)(Identity,error){return selected,nil}
 g,e:=NewDualScoped(dll,digest,scope,k,ep,tun);if e!=nil{t.Fatal(e)}
 ctx:=context.Background()
 defer func(){if e:=g.Release(ctx);e!=nil{t.Error(e)}}()
 tryTCP:=func()bool{c,e:=net.DialTimeout("tcp4",addr.String(),300*time.Millisecond);if e!=nil{return false};c.Close();return true}
 tryUDP:=func(token byte)bool{
  c,e:=net.DialUDP("udp4",nil,net.UDPAddrFromAddrPort(addr));if e!=nil{return false};defer c.Close()
  if _,e=c.Write([]byte{token});e!=nil{return false}
  _=udp.SetReadDeadline(time.Now().Add(300*time.Millisecond));b:=make([]byte,1);n,_,e:=udp.ReadFromUDP(b);return e==nil&&n==1&&b[0]==token
 }
 if !tryTCP()||!tryUDP(1){t.Fatal("baseline failed")}
 if e=g.Hold(ctx,lifecycle.Profile{ID:"test",Engine:"sing-box"});e!=nil{t.Fatal(e)}
 if !tryTCP()||!tryUDP(2){t.Fatal("dual endpoint not permitted")}
 if e=g.Commit(ctx,lifecycle.Profile{ID:"different",Engine:"sing-box"});e==nil{t.Fatal("unheld target committed")}
 // Native validation must reject overlapping physical and tunnel identities.
 if e=g.Commit(ctx,lifecycle.Profile{ID:"test",Engine:"sing-box"});e==nil{t.Fatal("same-interface commit accepted")}
 if e=g.VerifyCommitted(ctx,lifecycle.Profile{ID:"test",Engine:"sing-box"});e==nil{t.Fatal("rejected commit reported committed")}
 if !tryTCP()||!tryUDP(6){t.Fatal("rejected commit damaged endpoint hold")}
 selected=tunnel
 if e=g.Commit(ctx,lifecycle.Profile{ID:"test",Engine:"sing-box"});e!=nil{t.Fatal(e)}
 if resolutions!=1{t.Fatal("physical endpoint resolved again after tunnel start")}
 if e=g.VerifyCommitted(ctx,lifecycle.Profile{ID:"test",Engine:"sing-box"});e!=nil{t.Fatal(e)}
 recovered,e:=RecoverDualScoped(ctx,dll,digest,scope,path,ep,tun);if e!=nil{t.Fatal(e)}
 if tryTCP()||tryUDP(3){t.Fatal("recovery kept endpoint open")}
 if e=recovered.VerifyAbsent(ctx);e==nil{t.Fatal("installed hold reported absent")}
 // Cleanup one journal must not remove another independently owned policy.
 otherKeys,e:=NewDualKeys();if e!=nil{t.Fatal(e)}
 other,e:=NewDualScoped(dll,digest,scope,otherKeys,ep,tun);if e!=nil{t.Fatal(e)}
 defer other.Release(ctx)
 if e=other.Hold(ctx,lifecycle.Profile{});e!=nil{t.Fatal(e)}
 if e=RemoveJournaledDualScoped(ctx,dll,digest,scope,path);e!=nil{t.Fatal(e)}
 if e=recovered.VerifyAbsent(ctx);e!=nil{t.Fatal(e)}
 if e=other.VerifyAbsent(ctx);e==nil{t.Fatal("unrelated journal removed")}
 if tryTCP()||tryUDP(4){t.Fatal("unrelated hold lost")}
 if e=other.Release(ctx);e!=nil{t.Fatal(e)}
 if e=RemoveJournaledDualScoped(ctx,dll,digest,scope,path);e!=nil{t.Fatal("idempotent cleanup failed",e)}
 if !tryTCP()||!tryUDP(5){t.Fatal("release failed")}
 if _,e=os.Stat(path);e!=nil{t.Fatal("recovery journal removed")}
 t.Log("Exact journal cleanup, independent absence readback, unrelated hold and idempotent retry verified")
}
func mustInterfaces(t *testing.T)[]net.Interface{t.Helper();v,e:=net.Interfaces();if e!=nil{t.Fatal(e)};return v}
