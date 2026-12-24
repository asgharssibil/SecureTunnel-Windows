// Package control implements a bounded, versioned local IPC protocol.
// The transport must authenticate callers using Windows ACLs.
package control
import("bufio";"encoding/json";"errors";"io";"strings")
const Version=1
const MaxFrame=4096
type Request struct{ Version int `json:"version"`; Operation string `json:"operation"`; ProfileID string `json:"profileId,omitempty"` }
type Response struct{
 Version int `json:"version"`
 State string `json:"state"`
 Protection string `json:"protection"`
 CanConnect bool `json:"canConnect"`
 Busy bool `json:"busy,omitempty"`
 Generation uint64 `json:"generation,omitempty"`
 GlobalGuard bool `json:"globalGuard,omitempty"`
 RoutePreview bool `json:"routePreview,omitempty"`
 LabMode bool `json:"labMode,omitempty"`
 Engine string `json:"engine,omitempty"`
 ErrorCode string `json:"errorCode,omitempty"`
}
func DevelopmentStatus()Response{return Response{Version:Version,State:"Disconnected",Protection:"Not implemented",CanConnect:false}}
func badResponse(code string)Response{return Response{Version:Version,State:"Unknown",Protection:"Unknown",ErrorCode:code}}
func HandleCommand(r io.Reader,dispatch func(Request)Response)Response{
 line,e:=bufio.NewReaderSize(r,MaxFrame).ReadSlice('\n')
 if e!=nil||len(line)>=MaxFrame{return badResponse("INVALID_FRAME")}
 d:=json.NewDecoder(strings.NewReader(string(line)));d.DisallowUnknownFields()
 var req Request
 if d.Decode(&req)!=nil||d.Decode(new(any))!=io.EOF||req.Version!=Version{return badResponse("INVALID_REQUEST")}
 if req.Operation=="status"&&req.ProfileID!=""{return badResponse("INVALID_REQUEST")}
 return dispatch(req)
}
func DevelopmentDispatch(req Request)Response{
 switch req.Operation{case "status":return DevelopmentStatus();case "connect","disconnect","switch":return badResponse("NETWORK_BACKEND_NOT_READY");default:return badResponse("UNSUPPORTED_OPERATION")}
}
func Handle(r io.Reader,status func()Response)Response{
 return HandleCommand(r,func(req Request)Response{
  if req.Operation=="status"{return status()}
  return DevelopmentDispatch(req)
 })
}
func Write(w io.Writer,v Response)error{
 if v.Version!=Version{return errors.New("invalid response version")}
 return json.NewEncoder(w).Encode(v)
}
