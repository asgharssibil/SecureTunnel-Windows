package subscription
import("context";"errors";"io";"net/http";"time")
// Fetch is intended for the unprivileged client, never the privileged VPN service.
// Direct network policy and explicit consent must be enforced by its caller.
// No redirects, no public resolver fallback, and no response URL in errors.
func Fetch(ctx context.Context,source string)(Result,error){
 transport:=http.DefaultTransport.(*http.Transport).Clone();transport.Proxy=nil
 defer transport.CloseIdleConnections()
 return fetch(ctx,source,transport)
}
func fetch(ctx context.Context,source string,transport http.RoundTripper)(Result,error){
 u,e:=SourceURL(source);if e!=nil{return Result{},e}
 client:=&http.Client{Transport:transport,Timeout:20*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 req,e:=http.NewRequestWithContext(ctx,http.MethodGet,u.String(),nil);if e!=nil{return Result{},errors.New("subscription request invalid")}
 req.Header.Set("User-Agent","SecureTunnel-Windows/development")
 res,e:=client.Do(req);if e!=nil{return Result{},errors.New("subscription request failed")};defer res.Body.Close()
 if res.StatusCode!=http.StatusOK{return Result{},errors.New("subscription server returned non-success status")}
 b,e:=io.ReadAll(io.LimitReader(res.Body,MaxBody+1));if e!=nil||len(b)>MaxBody{return Result{},errors.New("subscription body unavailable or too large")}
 return Parse(string(b))
}
