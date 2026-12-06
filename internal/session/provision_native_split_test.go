package session

import (
 "context"
 "net/netip"
 "testing"
 "securetunnel/windows/internal/control"
 "securetunnel/windows/internal/engine"
)

func TestSplitNativeRejectedBeforeBootstrap(t *testing.T) {
 calls:=0
 f,e:=ProvisionWithSplitPolicy(func(context.Context,string,string)(netip.Addr,netip.Addr,error){
  calls++
  return netip.MustParseAddr("192.0.2.10"),netip.MustParseAddr("192.0.2.53"),nil
 },func(context.Context,Plan)error{return nil},SplitPolicy{ProfileID:id,Mode:engine.SplitBypassSelected,Paths:[]string{`C:\Apps\browser.exe`}})
 if e!=nil{t.Fatal(e)}
 for _,protocol:=range []string{"WireGuard","AmneziaWG"}{
  if e=f(context.Background(),control.ProvisionRequest{Version:control.Version,ProfileID:id,Protocol:protocol,Original:"synthetic"});e==nil{t.Fatal("native split accepted",protocol)}
 }
 if calls!=0{t.Fatal("unsupported policy triggered DNS bootstrap",calls)}
 if e=f(context.Background(),control.ProvisionRequest{Version:control.Version,ProfileID:id,Protocol:"trojan",Original:"trojan://synthetic@example.test:443"});e!=nil||calls!=1{t.Fatal("valid proxy rejected",e,calls)}
}
