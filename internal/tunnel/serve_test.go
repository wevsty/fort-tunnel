package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"syscall"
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

// blockingLogHandler 在收到指定消息时阻塞，便于测试退避期间的取消。
type blockingLogHandler struct {
	slog.Handler
	message string
	entered chan struct{}
	release chan struct{}
}

// Handle 在匹配消息时等待测试放行，其余记录交给底层处理器。
func (h *blockingLogHandler) Handle(ctx context.Context, record slog.Record) error {
	if record.Message == h.message {
		close(h.entered)
		<-h.release
	}
	return h.Handler.Handle(ctx, record)
}

// retryAcceptListener 第一次返回临时错误，第二次阻塞到 Close。
type retryAcceptListener struct {
	mu       sync.Mutex
	calls    int
	retried  chan struct{}
	closed   chan struct{}
	closeOne sync.Once
}

// Accept 第一次返回 EMFILE，之后阻塞直到被关闭。
func (l *retryAcceptListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	l.calls++
	call := l.calls
	l.mu.Unlock()

	if call == 1 {
		return nil, &net.OpError{Op: "accept", Err: syscall.EMFILE}
	}
	if call == 2 {
		close(l.retried)
	}
	<-l.closed
	return nil, net.ErrClosed
}

// Close 唤醒阻塞的 Accept。
func (l *retryAcceptListener) Close() error {
	l.closeOne.Do(func() { close(l.closed) })
	return nil
}

// Addr 返回固定地址。
func (l *retryAcceptListener) Addr() net.Addr { return stubAddr("retry:1") }

// TestServeRetriesTemporaryAcceptError 检查临时 Accept 错误会退避后重试。
func TestServeRetriesTemporaryAcceptError(t *testing.T) {
	listener := &retryAcceptListener{
		retried: make(chan struct{}),
		closed:  make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ServeOptions{
			Listener: listener,
			Dialer:   TCPDialer{},
			Logger:   discardLogger(),
		})
	}()

	select {
	case <-listener.retried:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not retry after temporary accept error")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not stop")
	}
}

// TestServeStopsDuringBackoff 检查退避等待期间取消能及时退出。
func TestServeStopsDuringBackoff(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	logger := slog.New(&blockingLogHandler{
		Handler: slog.NewTextHandler(io.Discard, nil),
		message: "accept failed; retrying",
		entered: entered,
		release: release,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ServeOptions{
			Listener: errorListener{err: &net.OpError{Op: "accept", Err: syscall.EMFILE}},
			Dialer:   TCPDialer{},
			Logger:   logger,
		})
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not enter backoff")
	}

	cancel()
	close(release)

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not stop during backoff")
	}
}

// TestIsTemporaryAcceptError 检查临时错误识别。
func TestIsTemporaryAcceptError(t *testing.T) {
	if !isTemporaryAcceptError(&net.OpError{Op: "accept", Err: syscall.EMFILE}) {
		t.Fatal("EMFILE should be temporary")
	}
	if !isTemporaryAcceptError(syscall.ENFILE) {
		t.Fatal("ENFILE should be temporary")
	}
	if isTemporaryAcceptError(errors.New("accept failed")) {
		t.Fatal("plain error should not be temporary")
	}
}

// TestNextAcceptBackoff 检查指数退避与封顶。
func TestNextAcceptBackoff(t *testing.T) {
	cases := []struct {
		name string
		in   time.Duration
		want time.Duration
	}{
		{"zero", 0, acceptBackoffMin},
		{"negative", -time.Second, acceptBackoffMin},
		{"double", acceptBackoffMin, 2 * acceptBackoffMin},
		{"reach max", acceptBackoffMax / 2, acceptBackoffMax},
		{"cap", acceptBackoffMax, acceptBackoffMax},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := nextAcceptBackoff(tc.in); got != tc.want {
				t.Fatalf("nextAcceptBackoff(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

// TestWaitForRetry 检查等待结果。
func TestWaitForRetry(t *testing.T) {
	if !waitForRetry(context.Background(), time.Millisecond) {
		t.Fatal("waitForRetry should return true after timer")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitForRetry(ctx, time.Hour) {
		t.Fatal("waitForRetry should return false after cancellation")
	}
}

// TestHandleRecoversPanic 检查连接协程 panic 被隔离并记录。
func TestHandleRecoversPanic(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()

	var output bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&output, nil))
	options := ServeOptions{
		Handshaker: handshakeFunc(func(context.Context, net.Conn) (net.Conn, error) {
			panic("boom")
		}),
		Dialer: dialFunc(func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("should not dial")
		}),
		Logger: logger,
	}

	handle(context.Background(), serverConn, options, logger)

	logged := output.String()
	if !strings.Contains(logged, "connection handler panic") {
		t.Fatalf("missing panic log: %s", logged)
	}
	if !strings.Contains(logged, "boom") {
		t.Fatalf("missing panic value: %s", logged)
	}
}
