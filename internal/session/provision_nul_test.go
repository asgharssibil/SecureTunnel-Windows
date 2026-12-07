package session

import (
 "context"
 "net/netip"
 "testing"
 "securetunnel/windows/internal/control"
)

func TestProvisionNULNeverBootstraps(t *testing.T) {
 f := Provision(func(context.Context,string,string)(netip.Addr,netip.Addr,error){
  t.Fatal("NUL payload reached DNS bootstrap")
  return netip.Addr{},netip.Addr{},nil
 },func(context.Context,Plan)error{
  t.Fatal("NUL payload reached store")
  return nil
 })
 for _, protocol := range []string{"WireGuard","AmneziaWG","trojan"} {
  for _, original := range []string{"\x00","prefix\x00suffix","suffix\x00"} {
   if err := f(context.Background(),control.ProvisionRequest{Version:control.Version,ProfileID:id,Protocol:protocol,Original:original}); err == nil {
    t.Fatalf("accepted NUL payload for %s",protocol)
   }
  }
 }
}
