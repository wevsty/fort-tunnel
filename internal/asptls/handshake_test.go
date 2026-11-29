package asptls

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"fort-tunnel/internal/asp"
	"fort-tunnel/internal/auth"
)

// newASPTLSServer 创建使用固定测试用户的 ASPTLS 服务端握手器。
func newASPTLSServer(t *testing.T, logger *slog.Logger) (asp.HashSpec, *Server) {
	t.Helper()

	spec := testSpec(t)
	users := []auth.User{{Name: "alice", Secret: "alice-secret"}}
	registry := testRegistry(t, spec, users)
	authenticator, err := asp.NewAuthenticator(asp.AuthenticatorOptions{
		Hash:        spec,
		Registry:    registry,
		Protocol:    "asptls",
		AcceptTime:  60 * time.Second,
		AuthTimeout: 2 * time.Second,
		Logger:      logger,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator returned error: %v", err)
	}
	server, err := NewServer(ServerOptions{
		Authenticator: authenticator,
		Spec:          spec,
		AuthTimeout:   2 * time.Second,
		Logger:        logger,
	})
	if err != nil {
		t.Fatalf("NewServer returned error: %v", err)
	}
	return spec, server
}

// newASPTLSClient 创建使用固定测试用户的 ASPTLS 客户端。
func newASPTLSClient(t *testing.T, spec asp.HashSpec, identity asp.Identity) *Client {
	t.Helper()

	aspDialer, err := asp.NewDialer(asp.DialerOptions{
		BaseDialer:  &net.Dialer{Timeout: 2 * time.Second},
		Hash:        spec,
		Identity:    identity,
		AuthTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}
	client, err := NewClient(ClientOptions{
		BaseDialer:  aspDialer,
		Spec:        spec,
		Identity:    identity,
		AuthTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient returned error: %v", err)
	}
	return client
}

// TestASPTLSDirectHandshake 检查 TLS 1.3 双向认证与证书一致性。
func TestASPTLSDirectHandshake(t *testing.T) {
	spec, server := newASPTLSServer(t, discardLogger())
	identity := testIdentity(t, spec, "alice", "alice-secret")
	client := newASPTLSClient(t, spec, identity)
	credentials, err := BuildCredentials(spec, identity)
	if err != nil {
		t.Fatalf("BuildCredentials returned error: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	serverResult := make(chan error, 1)
	go func() {
		rawConn, err := listener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		defer rawConn.Close()

		upgraded, err := server.Handshake(context.Background(), rawConn)
		if err != nil {
			serverResult <- err
			return
		}
		tlsConn, ok := upgraded.(*tls.Conn)
		if !ok {
			serverResult <- errNotTLSConn
			return
		}
		state := tlsConn.ConnectionState()
		if state.Version != tls.VersionTLS13 {
			serverResult <- errUnexpectedTLSVersion
			return
		}
		if !state.HandshakeComplete || len(state.PeerCertificates) == 0 {
			serverResult <- errMissingPeerCertificate
			return
		}
		payload := make([]byte, len("ping"))
		if _, err := io.ReadFull(tlsConn, payload); err != nil {
			serverResult <- err
			return
		}
		if string(payload) != "ping" {
			serverResult <- errUnexpectedPayload
			return
		}
		if _, err := tlsConn.Write([]byte("pong")); err != nil {
			serverResult <- err
			return
		}
		serverResult <- nil
	}()

	conn, err := client.DialContext(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("DialContext returned error: %v", err)
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		t.Fatalf("connection is %T, want *tls.Conn", conn)
	}
	state := tlsConn.ConnectionState()
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("TLS version = %x, want TLS 1.3", state.Version)
	}
	if state.DidResume {
		t.Fatal("session resumption must be disabled")
	}
	if len(state.PeerCertificates) == 0 {
		t.Fatal("missing peer certificate")
	}
	if !bytes.Equal(state.PeerCertificates[0].Raw, credentials.Certificate.Certificate[0]) {
		t.Fatal("peer certificate does not match derived identity")
	}

	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	response := make([]byte, len("pong"))
	if _, err := io.ReadFull(conn, response); err != nil {
		t.Fatalf("read response: %v", err)
	}
	if string(response) != "pong" {
		t.Fatalf("response = %q", response)
	}

	if err := <-serverResult; err != nil {
		t.Fatalf("server error: %v", err)
	}
}

// TestASPTLSRejectsTLS12 检查服务端拒绝 TLS 1.2。
func TestASPTLSRejectsTLS12(t *testing.T) {
	spec, server := newASPTLSServer(t, discardLogger())
	identity := testIdentity(t, spec, "alice", "alice-secret")
	credentials, err := BuildCredentials(spec, identity)
	if err != nil {
		t.Fatalf("BuildCredentials returned error: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	serverResult := make(chan error, 1)
	go func() {
		rawConn, err := listener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		defer rawConn.Close()
		_, err = server.Handshake(context.Background(), rawConn)
		serverResult <- err
	}()

	aspDialer, err := asp.NewDialer(asp.DialerOptions{
		BaseDialer:  &net.Dialer{Timeout: 2 * time.Second},
		Hash:        spec,
		Identity:    identity,
		AuthTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}
	rawConn, err := aspDialer.DialContext(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("ASP dial returned error: %v", err)
	}
	defer rawConn.Close()

	config := clientTLSConfig(credentials)
	config.MinVersion = tls.VersionTLS12
	// #nosec G402 -- 测试显式使用 TLS 1.2 验证服务端拒绝旧版本。
	config.MaxVersion = tls.VersionTLS12
	tlsConn := tls.Client(rawConn, config)
	_ = rawConn.SetDeadline(time.Now().Add(2 * time.Second))
	if err := tlsConn.Handshake(); err == nil {
		t.Fatal("expected TLS 1.2 handshake to be rejected")
	}

	if err := <-serverResult; err == nil {
		t.Fatal("expected server handshake error")
	}
}

// TestASPTLSWrongSecretFails 检查错误 secret 在 ASP 阶段失败且不泄漏密钥。
func TestASPTLSWrongSecretFails(t *testing.T) {
	spec, server := newASPTLSServer(t, discardLogger())

	identity := testIdentity(t, spec, "alice", "wrong-secret-value")
	client := newASPTLSClient(t, spec, identity)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = server.Handshake(context.Background(), conn)
	}()

	_, err = client.DialContext(context.Background(), "tcp", listener.Addr().String())
	if err == nil {
		t.Fatal("expected authentication failure")
	}
	message := err.Error()
	for _, secret := range []string{"wrong-secret-value", "alice-secret"} {
		if strings.Contains(message, secret) {
			t.Fatalf("error leaks secret %q: %s", secret, message)
		}
	}
}

var (
	errNotTLSConn             = errorString("connection is not *tls.Conn")
	errUnexpectedTLSVersion   = errorString("unexpected TLS version")
	errMissingPeerCertificate = errorString("missing peer certificate")
	errUnexpectedPayload      = errorString("unexpected payload")
)

// errorString 是测试用的轻量错误类型。
type errorString string

// Error 实现 error 接口。
func (e errorString) Error() string {
	return string(e)
}
