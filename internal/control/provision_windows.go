//go:build windows
package control
import("context";"errors";"net";"sync";"time")
const ProvisionPipeName=`\\.\pipe\SecureTunnel.Windows.Provision.v1`
type ProvisionHandler func(context.Context,ProvisionRequest)error
// ServeProvision is deliberately separate from the existing command pipe.
// Authenticate after reading the bounded frame, before accessing a registry.
// Only one provision operation can be active; no queued writes or client
// impersonation during processing. The provision-only development SCM may expose this
// listener for literal endpoints; production connection is not enabled.
func ServeProvision(ctx context.Context, l net.Listener, sid string, handler ProvisionHandler) error {
	return ServeProvisionWithStatus(ctx, l, sid, handler, func() Response {
		return Response{Version: Version, State: "Disconnected", Protection: "Unverified", CanConnect: false}
	})
}

// ServeProvisionWithStatus lets a qualified host report its real state in the
// acknowledgement. The handler and authentication path are unchanged; only
// the reply body reflects the live backend instead of a fixed development
// placeholder.
func ServeProvisionWithStatus(ctx context.Context, l net.Listener, sid string, handler ProvisionHandler, status func() Response) error {
	if l == nil {
		return errors.New("missing provision listener")
	}
	defer l.Close()
	if _, e := Descriptor(sid); e != nil || handler == nil || status == nil {
		return errors.New("invalid provision listener")
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = l.Close()
		case <-done:
		}
	}()
	slots := make(chan struct{}, 2)
	active := make(chan struct{}, 1)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, e := l.Accept()
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("provision accept failed")
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-slots }()
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			p, e := ReadProvision(c)
			if e != nil {
				_ = Write(c, badResponse("INVALID_FRAME"))
				return
			}
			if !authenticatePipe(c, sid) {
				_ = Write(c, badResponse("ACCESS_DENIED"))
				return
			}
			select {
			case active <- struct{}{}:
			default:
				_ = Write(c, badResponse("OPERATION_BUSY"))
				return
			}
			defer func() { <-active }()
			call, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			if e = handler(call, p); e != nil {
				_ = Write(c, badResponse("PROVISION_REJECTED"))
				return
			}
			_ = Write(c, status())
		}(c)
	}
}
