package engine

import("bufio";"encoding/hex";"errors";"io";"strconv";"strings";"time")
// PeerStats is deliberately limited to counters and handshake time. A native
// AWG UAPI get response contains private and preshared keys; do not retain,
// print, return or log raw responses.
type PeerStats struct{ LastHandshake time.Time; RX,TX uint64 }
func ParseAWGPeerStats(r io.Reader,peerHex string)(PeerStats,error){
 key,e:=hex.DecodeString(peerHex);if e!=nil||len(key)!=32{return PeerStats{},errors.New("invalid peer identifier")}
 bad:=errors.New("invalid native peer statistics")
 s:=bufio.NewScanner(io.LimitReader(r,1_000_001));s.Buffer(make([]byte,4096),65536)
 var result PeerStats
 var matched,seen,ended,errnoOK bool
 values:=map[string]uint64{}
 for s.Scan(){
  line:=s.Text()
  if line==""{ended=true;break}
  if errnoOK{return PeerStats{},bad}
  k,v,ok:=strings.Cut(line,"=");if !ok{return PeerStats{},bad}
  if k=="public_key"{
   matched=strings.EqualFold(v,peerHex)
   if matched{if seen{return PeerStats{},bad};seen=true}
   continue
  }
  if k=="errno"{if v!="0"{return PeerStats{},bad};errnoOK=true;continue}
  if !matched{continue}
  switch k{
  case "last_handshake_time_sec","last_handshake_time_nsec","rx_bytes","tx_bytes":
   if _,ok:=values[k];ok{return PeerStats{},bad}
   n,e:=strconv.ParseUint(v,10,64);if e!=nil{return PeerStats{},bad};values[k]=n
  }
 }
 if s.Err()!=nil||!ended||!errnoOK||!seen||len(values)!=4{return PeerStats{},bad}
 sec,ns:=values["last_handshake_time_sec"],values["last_handshake_time_nsec"]
 if sec>253402300799||ns>=1_000_000_000||sec==0&&ns!=0{return PeerStats{},bad}
 if sec!=0{result.LastHandshake=time.Unix(int64(sec),int64(ns))}
 result.RX,result.TX=values["rx_bytes"],values["tx_bytes"]
 return result,nil
}
// A recent handshake is necessary evidence, not proof of working routing.
func(s PeerStats) RecentHandshake(now,started time.Time,maxAge time.Duration)bool{
 return maxAge>0&&!s.LastHandshake.IsZero()&&!s.LastHandshake.Before(started)&&!s.LastHandshake.After(now)&&now.Sub(s.LastHandshake)<=maxAge
}
