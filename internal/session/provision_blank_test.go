package session

import (
 "context"
 "net/netip"
 "testing"
 "securetunnel/windows/internal/control"
)

func TestProvisionBlankOriginalNeverBootstraps(t *testing.T) {
 f := Provision(func(context.Context,string,string)(netip.Addr,netip.Addr,error){
  t.Fatal("blank input reached DNS bootstrap")
  return netip.Addr{},netip.Addr{},nil
 },func(context.Context,Plan)error{
  t.Fatal("blank input reached store")
  return nil
 })
 for _,original := range []string{"", " ", "\t\r\n", "\u00a0"} {
  for _,protocol := range []string{"WireGuard","AmneziaWG","trojan"} {
   if err := f(context.Background(),control.ProvisionRequest{Version:control.Version,ProfileID:id,Protocol:protocol,Original:original}); err == nil {
    t.Fatalf("accepted blank input for %s",protocol)
   }
  }
 }
}
