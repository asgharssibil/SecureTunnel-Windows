//go:build windows

package control

import (
 "context"
 "fmt"
 "net"
 "os"
 "sync/atomic"
 "testing"
 "time"

 "golang.org/x/sys/windows"
)

func TestProvisionClientRejectsUntrustedServer(t *testing.T) {
 // In-process fixture only; production never accepts a supplied verifier.
 verify := func(c net.Conn) bool {
  fd, ok := c.(interface{ Fd() uintptr })
  if !ok { return false }
  var pid uint32
  return windows.GetNamedPipeServerProcessId(windows.Handle(fd.Fd()), &pid) == nil && pid == uint32(os.Getpid())
 }
 for _, tc := range []struct {
  name string
  verify func(net.Conn) bool
  wantCalls int32
 }{
  {"unregistered", expectedProvisionServer, 0},
  {"rejected", func(net.Conn) bool { return false }, 0},
  {"verified", verify, 1},
 } {
  t.Run(tc.name, func(t *testing.T) {
   // Each case owns its listener and waits for shutdown. Rejected clients
   // close before sending a frame; server workers may still hold both slots
   // when the next client dials if the cases share a listener.
   ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
   defer cancel()
   user, e := windows.GetCurrentProcessToken().GetTokenUser()
   if e != nil { t.Fatal(e) }
   name := fmt.Sprintf(`\\.\pipe\SecureTunnel.Provision.Client.%d.%d.%s`, os.Getpid(), time.Now().UnixNano(), tc.name)
   listener, e := Listen(name, user.User.Sid.String())
   if e != nil { t.Fatal(e) }
   var calls atomic.Int32
   done := make(chan error, 1)
   go func() {
    done <- ServeProvision(ctx, listener, user.User.Sid.String(), func(context.Context, ProvisionRequest) error {
     calls.Add(1)
     return nil
    })
   }()
   defer func() {
    cancel()
    select {
    case e := <-done:
     if e != nil { t.Error(e) }
     if got := calls.Load(); got != tc.wantCalls { t.Errorf("handler calls = %d, want %d", got, tc.wantCalls) }
    case <-time.After(12*time.Second):
     t.Error("server shutdown timeout")
    }
   }()
   p := ProvisionRequest{Version:1, ProfileID:"0123456789abcdef0123456789abcdef", Protocol:"trojan", Original:"trojan://synthetic-secret@example.test:443"}
   e = provisionCandidate(ctx, name, p, tc.verify)
   if (e == nil) != (tc.wantCalls == 1) { t.Fatalf("unexpected provisioning result: %v", e) }
  })
 }
}
