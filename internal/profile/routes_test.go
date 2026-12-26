package profile

import (
 "encoding/base64"
 "strings"
 "testing"
)
func TestWindowsProfileCoverage(t *testing.T) {
 key:=base64.StdEncoding.EncodeToString(make([]byte,32))
 plain:="[Interface]\nPrivateKey = "+key+"\nAddress = 10.77.0.2/32,fd20::2/128\n[Peer]\nPublicKey = "+key+"\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = example.test:51820\n"
 for _,s:=range []string{plain, strings.Replace(plain,"[Peer]","Jc = 3\nJmin = 50\nJmax = 100\n[Peer]",1)}{
  if !FullWindowsRoutes(s){t.Fatal("valid native profile rejected")}
  for _,change:=range []string{",fd20::2/128",", ::/0","0.0.0.0/0, ","10.77.0.2/32,"}{
   if FullWindowsRoutes(strings.Replace(s,change,"",1)){t.Fatal("missing family accepted")}
  }
 }
}
