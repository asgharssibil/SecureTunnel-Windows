// Stand-alone lab witness. Uses the OS routing decision and an independent
// Mozilla CA set. No app code, configured proxy, host trust changes or redirects.
package main

import (
    "bufio"
    "crypto/tls"
    "crypto/x509"
    "errors"
    "fmt"
    "io"
    "net"
    "net/http"
    "net/netip"
    "os"
    "strings"
    "strconv"
    "time"
)

func main() {
    if len(os.Args) != 3 { os.Exit(10) }
    pem, err := os.ReadFile(os.Args[1])
    roots := x509.NewCertPool()
    if err != nil || !roots.AppendCertsFromPEM(pem) { os.Exit(11) }
    addr := "1.1.1.1:443"
    d := net.Dialer{Timeout:4*time.Second}
    name := "1.1.1.1"
    url := "https://1.1.1.1/cdn-cgi/trace"
    switch os.Args[2] {
    case "second":
        name = "api.ipify.org"
        url = "https://api.ipify.org/"
        addr = name+":443"
    case "direct":
    case "mapped": // The isolated VLESS server alone maps this to the trace service.
        addr = "198.18.11.7:18443"
    default:
        // Lab host only. Never pin or override the route in a guest probe.
        port, err := strconv.Atoi(os.Args[2])
        if err != nil || port < 40100 || port > 40149 { os.Exit(12) }
        d.LocalAddr = &net.TCPAddr{Port:port}
    }
    c, err := d.Dial("tcp4", addr)
    if err != nil { os.Exit(20) }
    defer c.Close()
    if c.SetDeadline(time.Now().Add(6*time.Second)) != nil { os.Exit(21) }
    s := tls.Client(c, &tls.Config{ServerName:name, RootCAs:roots, MinVersion:tls.VersionTLS12})
    if err = s.Handshake(); err != nil {
        var cert *tls.CertificateVerificationError
        if errors.As(err, &cert) { os.Exit(30) }
        os.Exit(31)
    }
    if len(s.ConnectionState().VerifiedChains) == 0 { os.Exit(32) }
    req, err := http.NewRequest("GET", url, nil)
    if err != nil { os.Exit(40) }
    req.Close = true
    if err = req.Write(s); err != nil { os.Exit(41) }
    res, err := http.ReadResponse(bufio.NewReader(s), req)
    if err != nil { os.Exit(42) }
    defer res.Body.Close()
    if res.StatusCode != 200 { os.Exit(43) }
    b, err := io.ReadAll(io.LimitReader(res.Body, 8193))
    if err != nil || len(b) > 8192 { os.Exit(44) }
    if os.Args[2] == "second" { b = []byte("ip="+strings.TrimSpace(string(b))) }
    var got netip.Addr
    for _, line := range strings.Split(string(b), "\n") {
        if !strings.HasPrefix(line,"ip=") { continue }
        ip, e := netip.ParseAddr(strings.TrimSpace(line[3:]))
        if e != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || got.IsValid() { os.Exit(45) }
        for _, p := range []string{"0.0.0.0/8","100.64.0.0/10","192.0.2.0/24","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","240.0.0.0/4"} {
            if netip.MustParsePrefix(p).Contains(ip) { os.Exit(46) }
        }
        got = ip
    }
    if !got.IsValid() { os.Exit(47) }
    // Captured by the caller in memory, never printed to the CI log.
    fmt.Printf("ip=%s\n", got)
}
