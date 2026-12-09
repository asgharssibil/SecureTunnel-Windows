//go:build windows && amd64

package main

import(
 "bytes"
 "encoding/json"
 "errors"
 "io"
 "net/netip"
 "os"
 "path/filepath"
 "strings"
 "securetunnel/windows/internal/session"
 "securetunnel/windows/internal/lifecycle"
 "securetunnel/windows/internal/staging"
)

// Administrative lab configuration, never accepted on a user pipe.
// Deliberately separate from production qualification: WFP scope is the
// service executable only, not the entire OS or the native engine.
type labConfig struct{
 Version int
 PlanRoot,SessionRoot,JournalRoot string
 WFPDLL,WFPSHA256 string
 Binaries session.Binaries
 TunnelDNS netip.Addr
 HealthServer netip.AddrPort
 HealthName string
 // Empty defaults to Strict. Off requires an explicit administrative
 // isolated-VM decision. A split policy is never enabled implicitly.
 Mode lifecycle.KillMode
 SplitRoot string
 ResolverServer netip.AddrPort
 ResolverName string
 ResolverSource netip.Addr
}
func validLabConfig(c labConfig)bool{
 if c.Version!=1||!c.TunnelDNS.IsValid()||c.TunnelDNS.IsUnspecified()||c.TunnelDNS.IsMulticast()||c.TunnelDNS.IsLoopback()||c.TunnelDNS.Is4In6()||c.TunnelDNS.Zone()!=""||!validLabHealthServer(c.HealthServer)||c.HealthName==""||len(c.HealthName)>253||strings.ContainsAny(c.HealthName," /\\:\r\n\x00"){return false}
 if c.Mode!=""&&c.Mode!=lifecycle.Strict&&c.Mode!=lifecycle.Smart&&c.Mode!=lifecycle.Off{return false}
 if c.SplitRoot!=""&&c.Mode!=lifecycle.Off{return false}
 if c.ResolverServer.IsValid()||c.ResolverName!=""||c.ResolverSource.IsValid(){
  if !validLabHealthServer(c.ResolverServer)||!c.ResolverSource.IsValid()||c.ResolverSource.IsUnspecified()||c.ResolverSource.IsLoopback()||c.ResolverSource.IsMulticast()||c.ResolverSource.IsLinkLocalUnicast()||c.ResolverSource.Is4In6()||c.ResolverSource.Zone()!=""||c.ResolverSource.Is4()!=c.ResolverServer.Addr().Is4()||!validResolverName(c.ResolverName){return false}
 }
 roots:=[]string{c.PlanRoot,c.SessionRoot,c.JournalRoot}
 if c.SplitRoot!=""{roots=append(roots,c.SplitRoot)}
 for i,v:=range roots{
  if !filepath.IsAbs(v)||filepath.Clean(v)!=v{return false}
  for j:=0;j<i;j++{if overlap(v,roots[j]){return false}}
 }
 return filepath.IsAbs(c.WFPDLL)&&filepath.Clean(c.WFPDLL)==c.WFPDLL
}
// Reject destinations that cannot represent a remote, unicast health peer.
func validLabHealthServer(server netip.AddrPort) bool {
 a := server.Addr()
 return server.IsValid() && server.Port()!=0 && !a.IsUnspecified() && !a.IsMulticast() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.Is4In6() && a.Zone()==""
}
func overlap(a,b string)bool{
 a,b=strings.ToLower(a),strings.ToLower(b)
 return a==b||strings.HasPrefix(a,b+string(filepath.Separator))||strings.HasPrefix(b,a+string(filepath.Separator))
}
func decodeLabConfig(b []byte)(labConfig,error){
 var c labConfig;bad:=errors.New("invalid isolated session lab configuration")
 if len(b)==0||len(b)>32768{return c,bad}
 d:=json.NewDecoder(bytes.NewReader(b));d.DisallowUnknownFields()
 if d.Decode(&c)!=nil||d.Decode(new(any))!=io.EOF||!validLabConfig(c){return labConfig{},bad}
 return c,nil
}
func initLabConfig(root,input string)error{
 lease,e:=staging.OpenProtectedRoot(root);if e!=nil{return e};defer lease.Close()
 f,e:=os.Open(input);if e!=nil{return e};defer f.Close()
 b,e:=io.ReadAll(io.LimitReader(f,32769));if e!=nil{return e}
 c,e:=decodeLabConfig(b);if e!=nil{return e}
 for _,v:=range labRoots(c){if overlap(root,v){return errors.New("overlapping lab roots")}}
 return staging.Create(filepath.Join(lease.Path(),"session-lab.dpapi"),b)
}
func loadLabConfig(root string)(labConfig,*staging.ProtectedRoot,error){
 lease,e:=staging.OpenProtectedRoot(root);if e!=nil{return labConfig{},nil,e}
 b,e:=staging.Read(filepath.Join(lease.Path(),"session-lab.dpapi"));if e!=nil{lease.Close();return labConfig{},nil,e}
 c,e:=decodeLabConfig(b);if e!=nil{lease.Close();return labConfig{},nil,e}
 for _,v:=range labRoots(c){if overlap(root,v){lease.Close();return labConfig{},nil,errors.New("overlapping lab roots")}}
 return c,lease,nil
}

func labRoots(c labConfig)[]string{
 roots:=[]string{c.PlanRoot,c.SessionRoot,c.JournalRoot,filepath.Dir(c.WFPDLL)}
 if c.SplitRoot!=""{roots=append(roots,c.SplitRoot)}
 return roots
}
func(c labConfig)killMode()lifecycle.KillMode{
 if c.Mode==lifecycle.Off||c.Mode==lifecycle.Smart{return c.Mode}
 return lifecycle.Strict
}

func validResolverName(s string)bool{
 if len(s)==0||len(s)>253||s!=strings.ToLower(s){return false}
 for _,label:=range strings.Split(s,"."){
  if len(label)==0||len(label)>63||label[0]=='-'||label[len(label)-1]=='-'{return false}
  for _,c:=range label{if !(c>='a'&&c<='z'||c>='0'&&c<='9'||c=='-'){return false}}
 }
 return true
}
