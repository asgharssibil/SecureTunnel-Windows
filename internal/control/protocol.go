// Package control implements a bounded, versioned local IPC protocol.
// The transport must authenticate callers using Windows ACLs.
package control
import("bufio";"encoding/json";"errors";"io";"strings")
const Version=1
const MaxFrame=4096
type Request struct{ Version int `json:"version"`; Operation string `json:"operation"` }
type Response struct{
 Version int `json:"version"`
 State string `json:"state"`
 Protection string `json:"protection"`
 CanConnect bool `json:"canConnect"`
 ErrorCode string `json:"errorCode,omitempty"`
}
func DevelopmentStatus()Response{return Response{Version:Version,State:"Disconnected",Protection:"Not implemented",CanConnect:false}}
func Handle(r io.Reader,status func()Response)Response{
 bad:=func(code string)Response{return Response{Version:Version,State:"Unknown",Protection:"Unknown",ErrorCode:code}}
 line,e:=bufio.NewReaderSize(r,MaxFrame).ReadSlice('\n')
 if e!=nil||len(line)>=MaxFrame{return bad("INVALID_FRAME")}
 d:=json.NewDecoder(strings.NewReader(string(line)));d.DisallowUnknownFields()
 var req Request
 if d.Decode(&req)!=nil||d.Decode(new(any))!=io.EOF||req.Version!=Version{return bad("INVALID_REQUEST")}
 switch req.Operation{case "status":return status();case "connect","disconnect","switch":return bad("NETWORK_BACKEND_NOT_READY");default:return bad("UNSUPPORTED_OPERATION")}
}
func Write(w io.Writer,v Response)error{
 if v.Version!=Version{return errors.New("invalid response version")}
 return json.NewEncoder(w).Encode(v)
}
