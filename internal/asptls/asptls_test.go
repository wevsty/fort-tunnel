package asptls

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"fort-tunnel/internal/asp"
	"fort-tunnel/internal/auth"
	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/identity"
	"fort-tunnel/internal/tunnel"
)

// discardLogger 返回丢弃全部输出的日志器。
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// testSetup 创建测试用哈希规格、用户身份和注册表。
func testSetup(t *testing.T) (hashspec.Spec, auth.User, identity.Identity, *identity.Registry) {
	t.Helper()
	spec, err := hashspec.New("sha3-256")
	if err != nil {
		t.Fatalf("hashspec.New returned error: %v", err)
	}
	user := auth.User{Name: "alice", Secret: "alice-secret"}
	derived, err := identity.New(spec, user)
	if err != nil {
		t.Fatalf("identity.New returned error: %v", err)
	}
	registry, err := identity.NewRegistry(spec, []auth.User{user})
	if err != nil {
		t.Fatalf("identity.NewRegistry returned error: %v", err)
	}
	return spec, user, derived, registry
}

// TestServerAndClientValidation 检查构造函数校验与委托握手错误。
func TestServerAndClientValidation(t *testing.T) {
	spec, _, user, registry := testSetup(t)

	if _, err := NewServer(ServerOptions{}); err == nil {
		t.Fatal("expected nil authenticator error")
	}
	authenticator, err := asp.NewAuthenticator(asp.AuthenticatorOptions{
		Hash:                  spec,
		Registry:              registry,
		Protocol:              "asptls",
		AcceptTime:            60 * time.Second,
		HandshakeTotalTimeout: time.Second,
		Logger:                discardLogger(),
	})
	if err != nil {
		t.Fatalf("asp.NewAuthenticator returned error: %v", err)
	}
	if _, err := NewServer(ServerOptions{
		Authenticator:         authenticator,
		Spec:                  spec,
		HandshakeTotalTimeout: time.Second,
	}); err != nil {
		t.Fatalf("NewServer returned error: %v", err)
	}
	server, err := NewServer(ServerOptions{
		Authenticator:         authenticator,
		Spec:                  spec,
		HandshakeTotalTimeout: time.Second,
		Logger:                discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewServer returned error: %v", err)
	}
	if _, err := server.Handshake(context.Background(), nil); err == nil {
		t.Fatal("expected nil connection error")
	}
	if _, err := NewServer(ServerOptions{
		Authenticator:         authenticator,
		Spec:                  spec,
		HandshakeTotalTimeout: 0,
		Logger:                discardLogger(),
	}); err == nil {
		t.Fatal("expected zero timeout error")
	}

	if _, err := NewClient(ClientOptions{Spec: spec, Identity: user, HandshakeTotalTimeout: time.Second}); err == nil {
		t.Fatal("expected nil base dialer error")
	}
	client, err := NewClient(ClientOptions{
		BaseDialer:            tunnel.TCPDialer{Timeout: time.Second},
		Spec:                  spec,
		Identity:              user,
		HandshakeTotalTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient returned error: %v", err)
	}
	if _, err := client.DialContext(context.Background(), "tcp", "bad-address"); err == nil {
		t.Fatal("expected dial error")
	}
}

// startEchoBackend 启动本地回环 echo 后端。
func startEchoBackend(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo backend: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(conn)
		}
	}()
	return listener.Addr().String()
}

// waitServe 等待 Serve 返回并检查错误。
func waitServe(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop in time")
	}
}

// TestASPTLSEndToEnd 检查 ASPTLS 完整转发链路与 v2 标签配置。
func TestASPTLSEndToEnd(t *testing.T) {
	spec, _, user, registry := testSetup(t)
	logger := discardLogger()
	authenticator, err := asp.NewAuthenticator(asp.AuthenticatorOptions{
		Hash:                  spec,
		Registry:              registry,
		Protocol:              "asptls",
		AcceptTime:            60 * time.Second,
		HandshakeTotalTimeout: 2 * time.Second,
		Logger:                logger,
	})
	if err != nil {
		t.Fatalf("asp.NewAuthenticator returned error: %v", err)
	}
	server, err := NewServer(ServerOptions{
		Authenticator:         authenticator,
		Spec:                  spec,
		HandshakeTotalTimeout: 2 * time.Second,
		Logger:                logger,
	})
	if err != nil {
		t.Fatalf("NewServer returned error: %v", err)
	}
	aspDialer, err := asp.NewDialer(asp.DialerOptions{
		BaseDialer:            &net.Dialer{Timeout: 2 * time.Second},
		Hash:                  spec,
		Identity:              user,
		HandshakeTotalTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("asp.NewDialer returned error: %v", err)
	}
	client, err := NewClient(ClientOptions{
		BaseDialer:            aspDialer,
		Spec:                  spec,
		Identity:              user,
		HandshakeTotalTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient returned error: %v", err)
	}

	backendAddr := startEchoBackend(t)
	serverCtx, cancelServer := context.WithCancel(context.Background())
	defer cancelServer()
	serverListener, err := tunnel.Listen(serverCtx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("server Listen returned error: %v", err)
	}
	serverDone := make(chan error, 1)
	go func() {
		serverDone <- tunnel.Serve(serverCtx, tunnel.ServeOptions{
			Listener:    serverListener,
			Dialer:      tunnel.TCPDialer{Timeout: 2 * time.Second},
			Target:      backendAddr,
			IdleTimeout: 5 * time.Second,
			Handshaker:  server,
			Logger:      logger,
		})
	}()

	clientCtx, cancelClient := context.WithCancel(context.Background())
	defer cancelClient()
	clientListener, err := tunnel.Listen(clientCtx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("client Listen returned error: %v", err)
	}
	clientDone := make(chan error, 1)
	go func() {
		clientDone <- tunnel.Serve(clientCtx, tunnel.ServeOptions{
			Listener:    clientListener,
			Dialer:      client,
			Target:      serverListener.Addr().String(),
			IdleTimeout: 5 * time.Second,
			Logger:      logger,
		})
	}()

	conn, err := net.DialTimeout("tcp", clientListener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial client listener: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	message := []byte("hello over asptls v2")
	if _, err := conn.Write(message); err != nil {
		t.Fatalf("write message: %v", err)
	}
	echo := make([]byte, len(message))
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(echo, message) {
		t.Fatalf("echo = %q, want %q", echo, message)
	}
	_ = conn.Close()
	cancelClient()
	waitServe(t, clientDone)
	cancelServer()
	waitServe(t, serverDone)

	if ProtocolTag != "ASPTLS-v2" {
		t.Fatalf("ProtocolTag = %q", ProtocolTag)
	}
}
