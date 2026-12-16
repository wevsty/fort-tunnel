package asp

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"fort-tunnel/internal/auth"
	"fort-tunnel/internal/tunnel"
)

// startASPTestEcho 启动本地回环 echo 后端。
func startASPTestEcho(t *testing.T) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo backend: %v", err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
	})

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

// TestASPEndToEnd 检查 ASP 客户端与服务端完整转发链路。
func TestASPEndToEnd(t *testing.T) {
	spec := mustSpec(t, "sha3-256")
	users := []auth.User{{Name: "alice", Secret: "alice-secret"}}
	registry := mustRegistry(t, spec, users)
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	logger := aspDiscardLogger()

	authenticator, err := NewAuthenticator(AuthenticatorOptions{
		Hash:                  spec,
		Registry:              registry,
		Protocol:              "asp",
		AcceptTime:            60 * time.Second,
		HandshakeTotalTimeout: 2 * time.Second,
		Logger:                logger,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator returned error: %v", err)
	}
	clientDialer, err := NewDialer(DialerOptions{
		BaseDialer:            &net.Dialer{Timeout: 2 * time.Second},
		Hash:                  spec,
		Identity:              identity,
		HandshakeTotalTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}

	backendAddr := startASPTestEcho(t)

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
			Handshaker:  authenticator,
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
			Dialer:      clientDialer,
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

	message := []byte("hello over asp")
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
}

// TestASPAuthBeforeBackendDial 检查未通过认证的连接不会触发后端拨号。
func TestASPAuthBeforeBackendDial(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	users := []auth.User{{Name: "alice", Secret: "alice-secret"}}
	registry := mustRegistry(t, spec, users)
	logger := aspDiscardLogger()

	authenticator, err := NewAuthenticator(AuthenticatorOptions{
		Hash:                  spec,
		Registry:              registry,
		Protocol:              "asp",
		AcceptTime:            60 * time.Second,
		HandshakeTotalTimeout: 200 * time.Millisecond,
		Logger:                logger,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator returned error: %v", err)
	}

	backendListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backendListener.Close()

	var backendAccepts atomic.Int32
	go func() {
		for {
			conn, err := backendListener.Accept()
			if err != nil {
				return
			}
			backendAccepts.Add(1)
			_ = conn.Close()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listener, err := tunnel.Listen(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen returned error: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		done <- tunnel.Serve(ctx, tunnel.ServeOptions{
			Listener:    listener,
			Dialer:      tunnel.TCPDialer{Timeout: time.Second},
			Target:      backendListener.Addr().String(),
			IdleTimeout: time.Second,
			Handshaker:  authenticator,
			Logger:      logger,
		})
	}()

	payloads := [][]byte{
		[]byte("short garbage"),
		make([]byte, AuthFrameSize),
	}
	for _, payload := range payloads {
		conn, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatalf("dial tunnel: %v", err)
		}
		_, _ = conn.Write(payload)
		_ = conn.Close()
	}

	time.Sleep(300 * time.Millisecond)
	if got := backendAccepts.Load(); got != 0 {
		t.Fatalf("backend accepted %d connections before authentication", got)
	}

	cancel()
	waitServe(t, done)
}
