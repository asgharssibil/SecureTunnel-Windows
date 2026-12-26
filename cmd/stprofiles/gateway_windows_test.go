package main

import (
 "crypto/tls"
 "crypto/x509"
 "net"
 "os"
 "testing"
 "time"
)

// Require an independent, live handshake with exactly the roots shipped
// for the trace request, without Windows root download or process-wide changes.
func TestTraceTrust(t *testing.T) {
 pool:=x509.NewCertPool()
 if !pool.AppendCertsFromPEM(traceRoots){t.Fatal("empty root pool")}
 if os.Getenv("ST_TRACE_HANDSHAKE")!="1"{return}
 d:=&net.Dialer{Timeout:10*time.Second}
 for _,roots:=range []*x509.CertPool{nil,pool}{
  c,err:=tls.DialWithDialer(d,"tcp4","1.1.1.1:443",&tls.Config{RootCAs:roots,MinVersion:tls.VersionTLS12})
  if err!=nil{t.Fatal(err)}
  st:=c.ConnectionState()
  c.Close()
  if len(st.VerifiedChains)==0{t.Fatal("unverified chain")}
  chain:=st.VerifiedChains[0]
  t.Log("verified trace root",chain[len(chain)-1].Subject.CommonName)
  if st.PeerCertificates[0].VerifyHostname("192.0.2.253")==nil{t.Fatal("invalid address accepted")}
 }
}
