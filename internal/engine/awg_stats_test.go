package engine
import("strings";"testing";"time")
func TestAWGStatsRedactionAndFreshness(t *testing.T){
 key:=strings.Repeat("ab",32)
 raw:="private_key=synthetic-secret\npublic_key="+key+"\npreshared_key=secret\nlast_handshake_time_sec=1000\nlast_handshake_time_nsec=0\nrx_bytes=30\ntx_bytes=40\nerrno=0\n\n"
 s,e:=ParseAWGPeerStats(strings.NewReader(raw),key);if e!=nil||s.RX!=30||s.TX!=40{t.Fatal("peer stats failed",e)}
 if !s.RecentHandshake(time.Unix(1001,0),time.Unix(999,0),time.Minute)||s.RecentHandshake(time.Unix(1001,0),time.Unix(1001,0),time.Minute){t.Fatal("stale generation handshake accepted")}
 for _,v:=range []string{strings.Replace(raw,"errno=0","errno=1",1),strings.TrimSuffix(raw,"\n"),strings.Replace(raw,"rx_bytes=30","rx_bytes=bad",1)}{if _,e:=ParseAWGPeerStats(strings.NewReader(v),key);e==nil||strings.Contains(e.Error(),"secret"){t.Fatal("bad response accepted or leaked")}}
}
