package asptls

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"fort-tunnel/internal/asp"
)

// startASPServer 在监听端口上执行一次指定服务端握手。
func startASPServer(t *testing.T, listener net.Listener, handshake func(net.Conn) error) <-chan error {
	t.Helper()

	result := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer conn.Close()
		result <- handshake(conn)
	}()
	return result
}

// TestServerHandshakeConfigForError 检查配置派生失败。
func TestServerHandshakeConfigForError(t *testing.T) {
	spec, server := newASPTLSServer(t, discardLogger())
	identity := testIdentity(t, spec, "alice", "alice-secret")

	broken := &Server{
		authenticator: server.authenticator,
		spec:          asp.HashSpec{},
		authTimeout:   time.Second,
		logger:        discardLogger(),
		configs:       make(map[uint64]*tls.Config),
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	result := startASPServer(t, listener, func(conn net.Conn) error {
		_, err := broken.Handshake(context.Background(), conn)
		return err
	})

	dialer, err := asp.NewDialer(asp.DialerOptions{
		BaseDialer:  &net.Dialer{Timeout: 2 * time.Second},
		Hash:        spec,
		Identity:    identity,
		AuthTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("asp.NewDialer returned error: %v", err)
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("DialContext returned error: %v", err)
	}
	defer conn.Close()

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("expected config derivation error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server handshake did not return in time")
	}
}

// TestServerHandshakeSetDeadlineError 检查握手期限设置失败。
func TestServerHandshakeSetDeadlineError(t *testing.T) {
	spec, server := newASPTLSServer(t, discardLogger())
	identity := testIdentity(t, spec, "alice", "alice-secret")

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	result := startASPServer(t, listener, func(conn net.Conn) error {
		wrapped := &deadlineErrorConn{Conn: conn, failAt: 1}
		_, err := server.Handshake(context.Background(), wrapped)
		return err
	})

	dialer, err := asp.NewDialer(asp.DialerOptions{
		BaseDialer:  &net.Dialer{Timeout: 2 * time.Second},
		Hash:        spec,
		Identity:    identity,
		AuthTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("asp.NewDialer returned error: %v", err)
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("DialContext returned error: %v", err)
	}
	defer conn.Close()

	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "set ASPTLS handshake deadline") {
			t.Fatalf("error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server handshake did not return in time")
	}
}

// TestServerHandshakeClearDeadlineError 检查握手成功后清除期限失败。
func TestServerHandshakeClearDeadlineError(t *testing.T) {
	spec, server := newASPTLSServer(t, discardLogger())
	identity := testIdentity(t, spec, "alice", "alice-secret")
	client := newASPTLSClient(t, spec, identity)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	result := startASPServer(t, listener, func(conn net.Conn) error {
		wrapped := &deadlineErrorConn{Conn: conn, failAt: 2}
		_, err := server.Handshake(context.Background(), wrapped)
		return err
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, "tcp", listener.Addr().String())
	if err == nil {
		_ = conn.Close()
	}

	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "clear ASPTLS handshake deadline") {
			t.Fatalf("error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server handshake did not return in time")
	}
}

// TestClientDialContextClearDeadlineError 检查客户端清除期限失败。
func TestClientDialContextClearDeadlineError(t *testing.T) {
	spec := testSpec(t)
	identity := testIdentity(t, spec, "alice", "alice-secret")
	credentials, err := BuildCredentials(spec, identity)
	if err != nil {
		t.Fatalf("BuildCredentials returned error: %v", err)
	}

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	wrapped := &deadlineErrorConn{Conn: clientConn, failAt: 2}
	client, err := NewClient(ClientOptions{
		BaseDialer:  fakeDialer{conn: wrapped},
		Spec:        spec,
		Identity:    identity,
		AuthTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient returned error: %v", err)
	}

	serverResult := make(chan error, 1)
	go func() {
		tlsConn := tls.Server(serverConn, serverTLSConfig(credentials))
		serverResult <- tlsConn.Handshake()
	}()

	if _, err := client.DialContext(context.Background(), "tcp", "pipe"); err == nil ||
		!strings.Contains(err.Error(), "clear ASPTLS handshake deadline") {
		t.Fatalf("error = %v", err)
	}

	select {
	case err := <-serverResult:
		if err != nil {
			t.Fatalf("server handshake returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server handshake did not return in time")
	}
}

// TestStaticServerClearDeadlineError 检查透明 TLS 服务端清除期限失败。
func TestStaticServerClearDeadlineError(t *testing.T) {
	certFile, keyFile, _ := writeTestCertificate(t)
	server, err := NewStaticServer(StaticServerOptions{
		CertFile:    certFile,
		KeyFile:     keyFile,
		AuthTimeout: 2 * time.Second,
		Logger:      discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticServer returned error: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	result := startASPServer(t, listener, func(conn net.Conn) error {
		wrapped := &deadlineErrorConn{Conn: conn, failAt: 2}
		_, err := server.Handshake(context.Background(), wrapped)
		return err
	})

	client, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13,
		// #nosec G402 -- 测试客户端连接自签证书服务端，跳过证书校验。
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("tls.Dial returned error: %v", err)
	}
	defer client.Close()

	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "clear TLS handshake deadline") {
			t.Fatalf("error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server handshake did not return in time")
	}
}
