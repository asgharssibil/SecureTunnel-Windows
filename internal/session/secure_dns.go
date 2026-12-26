package session

import (
 "context"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "net/netip"
 "net/url"
 "strings"
 "time"
)

// Resolve only the VPN endpoint over HTTPS to a fixed IP. No OS resolver,
// system proxy, redirects, plain DNS, or arbitrary request URL.
func SecureLookup(ctx context.Context,host string)([]netip.Addr,error){
 bad:=errors.New("secure lookup unavailable")
 h,e:=canonicalHost(host)
 if e!=nil||!strings.Contains(h,"."){return nil,bad}
 tr:=&http.Transport{DisableCompression:true}
 defer tr.CloseIdleConnections()
 c:=http.Client{Transport:tr,Timeout:6*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 for _,kind:=range []string{"A","AAAA"}{
  req,e:=http.NewRequestWithContext(ctx,"GET","https://1.1.1.1/dns-query?name="+url.QueryEscape(h)+"&type="+kind,nil)
  if e!=nil{return nil,bad}
  req.Header.Set("Accept","application/dns-json")
  r,e:=c.Do(req);if e!=nil{return nil,bad}
  body,e:=io.ReadAll(io.LimitReader(r.Body,32769));r.Body.Close()
  var d struct{Status int; Answer []struct{Type int;Data string}}
  if e!=nil||r.StatusCode!=200||len(body)>32768||json.Unmarshal(body,&d)!=nil||d.Status!=0{return nil,bad}
  for _,v:=range d.Answer{
   a,e:=netip.ParseAddr(v.Data)
   if e==nil&&usableEndpointIP(a)&&a.IsGlobalUnicast()&&!a.IsPrivate()&&((v.Type==1&&a.Is4())||(v.Type==28&&a.Is6())){return []netip.Addr{a},nil}
  }
 }
 return nil,bad
}
