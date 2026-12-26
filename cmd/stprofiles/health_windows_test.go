package main

import (
 "context"
 "crypto/tls"
 "encoding/binary"
 "io"
 "net"
 "net/http"
 "net/netip"
 "strings"
 "testing"
 "time"
)

type roundTripFunc func(*http.Request)(*http.Response,error)
func (f roundTripFunc)RoundTrip(req *http.Request)(*http.Response,error){return f(req)}

func TestHealthRetryBounded(t *testing.T){
 for _,test:=range []struct{name string;code int;err error;calls int}{
  {"temporary",503,nil,2},{"permanent",403,nil,1},{"certificate",0,&tls.CertificateVerificationError{Err:io.EOF},1},{"ok",200,nil,1},
 }{
  t.Run(test.name,func(t *testing.T){
   n:=0
   c:=&http.Client{Transport:roundTripFunc(func(r *http.Request)(*http.Response,error){
    n++
    if r.URL.Host!="1.1.1.1"{t.Error("wrong target")}
    if test.err!=nil{return nil,test.err}
    return &http.Response{StatusCode:test.code,Body:io.NopCloser(strings.NewReader(""))},nil
   })}
   req,_:=http.NewRequest("GET","https://1.1.1.1/",nil)
   r,_:=traceRequest(context.Background(),c,req)
   if r!=nil{r.Body.Close()}
   if n!=test.calls{t.Fatal(n)}
  })
 }
}
func TestExitClassification(t *testing.T){
 for _,v:=range []string{"127.0.0.1","192.0.2.1","100.65.1.2","::1","10.0.0.1","198.18.11.7"}{
  if publicV4(netip.MustParseAddr(v)){t.Fatal("nonpublic exit accepted")}
 }
 if !publicV4(netip.MustParseAddr("1.1.1.1")){t.Fatal("public IP rejected")}
}
func TestBoundDNS(t *testing.T){
 for _,answer:=range []bool{false,true}{
  ctx,cancel:=context.WithTimeout(context.Background(),4*time.Second)
  result:=checkDNS(ctx,func(context.Context)(net.Conn,error){
   if !answer{return nil,io.EOF}
   a,b:=net.Pipe()
   go func(){
    defer b.Close()
    b.SetDeadline(time.Now().Add(2*time.Second))
    var size uint16
    if binary.Read(b,binary.BigEndian,&size)!=nil||size<29{return}
    q:=make([]byte,size)
    if _,err:=io.ReadFull(b,q);err!=nil{return}
    q=q[:29]
    q[2],q[3],q[7],q[11]=129,128,1,0
    q=append(q,192,12,0,1,0,1,0,0,0,1,0,4,93,184,216,34)
    binary.Write(b,binary.BigEndian,uint16(len(q)))
    b.Write(q)
   }()
   return a,nil
  })
  cancel()
  if result!=answer{t.Fatalf("DNS over bound transport expected %v",answer)}
 }
}
