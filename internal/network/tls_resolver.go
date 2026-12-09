package network

import(
 "context"
 "crypto/rand"
 "crypto/tls"
 "crypto/x509"
 "encoding/binary"
 "errors"
 "io"
 "net"
 "net/netip"
 "strings"
 "syscall"
 "time"
)

// TLSResolver performs DNS-over-TLS to an explicitly provisioned numeric
// resolver. No system DNS, search suffix, UDP fallback or HTTP proxy.
// Authorize must verify the live guard permits only this resolver path;
// source binding and this callback are not themselves a global kill switch.
type TLSResolver struct{
 Server netip.AddrPort
 ServerName string
 Source netip.Addr
 Roots *x509.CertPool
 Authorize func(context.Context,netip.AddrPort)error
 // Trusted platform socket binding, never set by imported profiles.
 SocketControl func(context.Context,string,string,syscall.RawConn)error
}
var errDNS=errors.New("authenticated DNS resolution failed")
func dnsHost(s string)bool{
 if len(s)==0||len(s)>253||s!=strings.ToLower(s){return false}
 for _,label:=range strings.Split(s,"."){
  if len(label)==0||len(label)>63||label[0]=='-'||label[len(label)-1]=='-'{return false}
  for _,c:=range label{if !(c>='a'&&c<='z'||c>='0'&&c<='9'||c=='-'){return false}}
 };return true
}
func dnsAddress(a netip.Addr)bool{return a.IsValid()&&!a.IsUnspecified()&&!a.IsMulticast()&&!a.Is4In6()&&a.Zone()==""}
func dnsQuery(host string,typ uint16)([]byte,error){
 if !dnsHost(host)||(typ!=1&&typ!=28){return nil,errDNS}
 q:=make([]byte,12);if _,e:=rand.Read(q[:2]);e!=nil{return nil,errDNS}
 binary.BigEndian.PutUint16(q[2:],0x0100);binary.BigEndian.PutUint16(q[4:],1)
 for _,label:=range strings.Split(host,"."){q=append(q,byte(len(label)));q=append(q,label...)}
 q=append(q,0,byte(typ>>8),byte(typ),0,1);return q,nil
}
// Read compressed names with a strict bounds/iteration cap and backwards
// pointers only. Return the next offset in the original wire stream.
func dnsName(b []byte,off int)(string,int,error){
 next:=-1;var labels []string;size:=0
 for steps:=0;steps<128;steps++{
  if off<0||off>=len(b){return "",0,errDNS}
  n:=int(b[off])
  if n&0xc0==0xc0{
   if off+1>=len(b){return "",0,errDNS}
   target:=(n&0x3f)<<8|int(b[off+1]);if target>=off||target<12{return "",0,errDNS}
   if next<0{next=off+2};off=target;continue
  }
  off++
  if n==0{if next<0{next=off};name:=strings.ToLower(strings.Join(labels,"."));if !dnsHost(name){return "",0,errDNS};return name,next,nil}
  if n>63||off+n>len(b){return "",0,errDNS}
  size+=n+1;if size>254{return "",0,errDNS}
  labels=append(labels,string(b[off:off+n]));off+=n
 };return "",0,errDNS
}
func dnsAnswers(q,b []byte,host string,typ uint16)([]netip.Addr,error){
 if len(q)<12||len(b)<12||len(b)>16384||b[0]!=q[0]||b[1]!=q[1]{return nil,errDNS}
 flags:=binary.BigEndian.Uint16(b[2:]);if flags&0x8000==0||flags&0x7800!=0||flags&0x0200!=0||flags&15!=0||binary.BigEndian.Uint16(b[4:])!=1{return nil,errDNS}
 count:=int(binary.BigEndian.Uint16(b[6:]));if count>128{return nil,errDNS}
 name,pos,e:=dnsName(b,12)
 if e!=nil||name!=host||pos+4>len(b)||binary.BigEndian.Uint16(b[pos:])!=typ||binary.BigEndian.Uint16(b[pos+2:])!=1{return nil,errDNS}
 pos+=4
 aliases:=map[string]string{};records:=map[string][]netip.Addr{}
 for i:=0;i<count;i++{
  owner,next,e:=dnsName(b,pos);if e!=nil||next+10>len(b){return nil,errDNS}
  rt:=binary.BigEndian.Uint16(b[next:]);class:=binary.BigEndian.Uint16(b[next+2:]);n:=int(binary.BigEndian.Uint16(b[next+8:]));pos=next+10
  end:=pos+n;if end>len(b){return nil,errDNS}
  if class==1{
   switch rt{
   case 5:
    target,after,e:=dnsName(b,pos);if e!=nil||after!=end{return nil,errDNS}
    if old,ok:=aliases[owner];ok&&old!=target{return nil,errDNS};aliases[owner]=target
   case 1:
    if n!=4{return nil,errDNS};if typ==1{var a [4]byte;copy(a[:],b[pos:end]);records[owner]=append(records[owner],netip.AddrFrom4(a))}
   case 28:
    if n!=16{return nil,errDNS};if typ==28{var a [16]byte;copy(a[:],b[pos:end]);records[owner]=append(records[owner],netip.AddrFrom16(a))}
   }
  };pos=end
 }
 seen:=map[string]bool{}
 for i:=0;i<16;i++{
  if seen[host]{return nil,errDNS};seen[host]=true
  if target,ok:=aliases[host];ok{if len(records[host])>0{return nil,errDNS};host=target;continue}
  answers:=records[host];if len(answers)>32{return nil,errDNS};return answers,nil
 };return nil,errDNS
}
func(r TLSResolver)query(ctx context.Context,host string,typ uint16)([]netip.Addr,error){
 if r.Authorize==nil||!dnsAddress(r.Server.Addr())||r.Server.Port()==0||!dnsAddress(r.Source)||r.Source.Is4()!=r.Server.Addr().Is4()||!dnsHost(r.ServerName){return nil,errDNS}
 q,e:=dnsQuery(host,typ);if e!=nil{return nil,errDNS}
 if ctx.Err()!=nil{return nil,errDNS}
 if e=r.Authorize(ctx,r.Server);e!=nil||ctx.Err()!=nil{return nil,errDNS}
 d:=tls.Dialer{NetDialer:&net.Dialer{Timeout:4*time.Second,LocalAddr:&net.TCPAddr{IP:r.Source.AsSlice()},ControlContext:r.SocketControl},Config:&tls.Config{ServerName:r.ServerName,RootCAs:r.Roots,MinVersion:tls.VersionTLS12}}
 c,e:=d.DialContext(ctx,"tcp",r.Server.String());if e!=nil{return nil,errDNS};defer c.Close()
 stop:=context.AfterFunc(ctx,func(){_ = c.Close()});defer stop()
 deadline,_:=ctx.Deadline();if c.SetDeadline(deadline)!=nil{return nil,errDNS}
 frame:=make([]byte,2,len(q)+2);binary.BigEndian.PutUint16(frame,uint16(len(q)));frame=append(frame,q...)
 if n,e:=c.Write(frame);e!=nil||n!=len(frame){return nil,errDNS}
 var hdr [2]byte;if _,e=io.ReadFull(c,hdr[:]);e!=nil{return nil,errDNS}
 n:=int(binary.BigEndian.Uint16(hdr[:]));if n<12||n>16384{return nil,errDNS}
 b:=make([]byte,n);if _,e=io.ReadFull(c,b);e!=nil{return nil,errDNS}
 answers,e:=dnsAnswers(q,b,host,typ);if e!=nil||ctx.Err()!=nil{return nil,errDNS}
 if e=r.Authorize(ctx,r.Server);e!=nil||ctx.Err()!=nil{return nil,errDNS};return answers,nil
}
// Lookup intentionally stops on a valid A answer. AAAA is tried only on
// authenticated empty A answers, never after transport/TLS/guard failure.
func(r TLSResolver)Lookup(ctx context.Context,host string)([]netip.Addr,error){
 ctx,cancel:=context.WithTimeout(ctx,10*time.Second);defer cancel()
 a,e:=r.query(ctx,host,1);if e!=nil{return nil,e}
 if len(a)>0{return a,nil}
 a,e=r.query(ctx,host,28);if e!=nil||len(a)==0{return nil,errDNS};return a,nil
}
