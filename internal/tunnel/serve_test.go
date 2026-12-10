package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// handshakeFunc 是测试用握手函数。
type handshakeFunc func(ctx context.Context, conn net.Conn) (net.Conn, error)

// Handshake 实现 ConnHandshaker。
func (f handshakeFunc) Handshake(ctx context.Context, conn net.Conn) (net.Conn, error) {
	return f(ctx, conn)
}

// dialFunc 是测试用拨号函数。
type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// DialContext 实现 ConnDialer。
func (f dialFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

// stubTicket 记录准入凭据调用次数。
type stubTicket struct {
	mu        sync.Mutex
	succeeded int
	failed    int
	closed    int
	reason    string
}

// AuthSucceeded 记录成功调用。
func (t *stubTicket) AuthSucceeded() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.succeeded++
}

// AuthFailed 记录失败调用。
func (t *stubTicket) AuthFailed(reason string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.failed++
	t.reason = reason
}

// Close 记录关闭调用。
func (t *stubTicket) Close() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.closed++
}

// counts 返回调用计数。
func (t *stubTicket) counts() (succeeded, failed, closed int, reason string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.succeeded, t.failed, t.closed, t.reason
}

// stubGuard 是测试用准入控制器。
type stubGuard struct {
	ticket     AdmissionTicket
	err        error
	expectAuth bool
}

// Admit 返回预设结果。
func (g *stubGuard) Admit(_ net.Addr, expectAuth bool) (AdmissionTicket, error) {
	g.expectAuth = expectAuth
	return g.ticket, g.err
}

// TestHandleRejectsBeforeDial 检查准入拒绝时不会拨后端。
func TestHandleRejectsBeforeDial(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()

	dialed := false
	guard := &stubGuard{err: ErrTestRejected}
	options := ServeOptions{
		Guard:  guard,
		Target: "127.0.0.1:1",
		Dialer: dialFunc(func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("should not dial")
		}),
		Logger: discardLogger(),
	}

	handle(context.Background(), serverConn, options, discardLogger())

	if dialed {
		t.Fatal("backend dial must not happen after admission rejection")
	}
	if guard.ticket != nil {
		t.Fatal("rejected admission should not return a ticket")
	}
}

// TestHandleAuthFailureNotifiesGuard 检查握手失败记录失败且不拨后端。
func TestHandleAuthFailureNotifiesGuard(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()

	ticket := &stubTicket{}
	guard := &stubGuard{ticket: ticket}
	dialed := false
	options := ServeOptions{
		Guard:                  guard,
		Target:                 "127.0.0.1:1",
		Handshaker:             handshakeFunc(func(context.Context, net.Conn) (net.Conn, error) { return nil, ErrTestHandshake }),
		HandshakeFailureReason: "test_handshake_failure",
		Dialer: dialFunc(func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("should not dial")
		}),
		Logger: discardLogger(),
	}

	handle(context.Background(), serverConn, options, discardLogger())

	if dialed {
		t.Fatal("backend dial must not happen after handshake failure")
	}
	if !guard.expectAuth {
		t.Fatal("expectAuth should be true when a handshaker is configured")
	}
	succeeded, failed, closed, reason := ticket.counts()
	if succeeded != 0 || failed != 1 || closed != 1 {
		t.Fatalf("ticket counts succeeded=%d failed=%d closed=%d", succeeded, failed, closed)
	}
	if reason != "test_handshake_failure" {
		t.Fatalf("failure reason = %q", reason)
	}
}

// TestHandleHandshakeSuccessNotifiesGuard 检查握手成功通知并进入转发。
func TestHandleHandshakeSuccessNotifiesGuard(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	backendConn, backendPeer := net.Pipe()
	defer backendPeer.Close()

	ticket := &stubTicket{}
	guard := &stubGuard{ticket: ticket}
	options := ServeOptions{
		Guard:      guard,
		Target:     "127.0.0.1:1",
		Handshaker: handshakeFunc(func(_ context.Context, conn net.Conn) (net.Conn, error) { return conn, nil }),
		Dialer: dialFunc(func(context.Context, string, string) (net.Conn, error) {
			return backendConn, nil
		}),
		Logger: discardLogger(),
	}

	done := make(chan struct{})
	go func() {
		handle(context.Background(), serverConn, options, discardLogger())
		close(done)
	}()

	_ = clientConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := clientConn.Write([]byte("ping")); err != nil {
		t.Fatalf("client write: %v", err)
	}
	payload := make([]byte, 4)
	if _, err := io.ReadFull(backendPeer, payload); err != nil {
		t.Fatalf("backend read: %v", err)
	}
	if string(payload) != "ping" {
		t.Fatalf("backend got %q", payload)
	}

	_ = clientConn.Close()
	_ = backendPeer.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handle did not return")
	}

	succeeded, failed, closed, _ := ticket.counts()
	if succeeded != 1 || failed != 0 || closed != 1 {
		t.Fatalf("ticket counts succeeded=%d failed=%d closed=%d", succeeded, failed, closed)
	}
}

var (
	// ErrTestRejected 是测试用准入错误。
	ErrTestRejected = errors.New("test rejection")
	// ErrTestHandshake 是测试用握手错误。
	ErrTestHandshake = errors.New("test handshake failure")
)

// TestHandleNilTicket 检查准入控制器返回 nil 凭据时不会拨后端。
func TestHandleNilTicket(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()

	dialed := false
	options := ServeOptions{
		Guard:  &stubGuard{},
		Target: "127.0.0.1:1",
		Dialer: dialFunc(func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("should not dial")
		}),
		Logger: discardLogger(),
	}

	handle(context.Background(), serverConn, options, discardLogger())
	if dialed {
		t.Fatal("backend dial must not happen when ticket is nil")
	}
}

// TestHandleAuthFailureDefaultReason 检查未配置原因时使用 handshake_failure。
func TestHandleAuthFailureDefaultReason(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()

	ticket := &stubTicket{}
	options := ServeOptions{
		Guard:      &stubGuard{ticket: ticket},
		Handshaker: handshakeFunc(func(context.Context, net.Conn) (net.Conn, error) { return nil, ErrTestHandshake }),
		Logger:     discardLogger(),
	}

	handle(context.Background(), serverConn, options, discardLogger())

	_, failed, _, reason := ticket.counts()
	if failed != 1 || reason != "handshake_failure" {
		t.Fatalf("ticket failed=%d reason=%q, want 1 and handshake_failure", failed, reason)
	}
}

// TestHandleHandshakeNilConn 检查握手返回 nil 连接时不拨后端。
func TestHandleHandshakeNilConn(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()

	dialed := false
	options := ServeOptions{
		Handshaker: handshakeFunc(func(context.Context, net.Conn) (net.Conn, error) { return nil, nil }),
		Dialer: dialFunc(func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("should not dial")
		}),
		Logger: discardLogger(),
	}

	handle(context.Background(), serverConn, options, discardLogger())
	if dialed {
		t.Fatal("backend dial must not happen when handshake returns nil")
	}
}

// nilRemoteConn 模拟 RemoteAddr 返回 nil 的连接。
type nilRemoteConn struct {
	net.Conn
}

// RemoteAddr 返回 nil。
func (nilRemoteConn) RemoteAddr() net.Addr {
	return nil
}

// TestRemoteAddress 检查对端地址为空与正常两种情况。
func TestRemoteAddress(t *testing.T) {
	if got := remoteAddress(nil); got != "" {
		t.Fatalf("remoteAddress(nil) = %q, want empty", got)
	}

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	if got := remoteAddress(serverConn); got == "" {
		t.Fatal("remoteAddress should return pipe address")
	}
	if got := remoteAddress(nilRemoteConn{Conn: serverConn}); got != "" {
		t.Fatalf("remoteAddress(nilRemote) = %q, want empty", got)
	}
}
