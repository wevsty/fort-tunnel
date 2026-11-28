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
	"fort-tunnel/internal/tunnel"
)

// startASPTLSTestEcho 启动本地回环 echo 后端。
func startASPTLSTestEcho(t *testing.T) string {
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

// waitASPTLSServe 等待 Serve 返回并检查错误。
func waitASPTLSServe(t *testing.T, done <-chan error) {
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

// TestASPTLSEndToEnd 检查 ASPTLS 客户端与服务端经 tunnel 的完整转发链路。
func TestASPTLSEndToEnd(t *testing.T) {
	spec, server := newASPTLSServer(t, discardLogger())
	identity := testIdentity(t, spec, "alice", "alice-secret")
	client := newASPTLSClient(t, spec, identity)
	logger := discardLogger()

	backendAddr := startASPTLSTestEcho(t)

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

	message := []byte("hello over asptls")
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
	waitASPTLSServe(t, clientDone)
	cancelServer()
	waitASPTLSServe(t, serverDone)
}

// TestASPTLSTLSFailureLog 检查 TLS 握手失败日志的稳定字段。
func TestASPTLSTLSFailureLog(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	spec, server := newASPTLSServer(t, logger)
	identity := testIdentity(t, spec, "alice", "alice-secret")

	aspDialer, err := asp.NewDialer(asp.DialerOptions{
		BaseDialer:  &net.Dialer{Timeout: 2 * time.Second},
		Hash:        spec,
		Identity:    identity,
		AuthTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	serverResult := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		defer conn.Close()
		_, err = server.Handshake(context.Background(), conn)
		serverResult <- err
	}()

	rawConn, err := aspDialer.DialContext(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("ASP dial returned error: %v", err)
	}
	_, _ = rawConn.Write([]byte("not a TLS client hello"))
	_ = rawConn.Close()

	if err := <-serverResult; err == nil {
		t.Fatal("expected TLS handshake failure")
	}

	record := decodeLastLogRecord(t, output.String())
	if record["msg"] != "tls handshake failure" {
		t.Fatalf("msg = %v", record["msg"])
	}
	if record["event"] != "tls_handshake_failure" {
		t.Fatalf("event = %v", record["event"])
	}
	if record["protocol"] != "asptls" {
		t.Fatalf("protocol = %v", record["protocol"])
	}
	if record["remote_ip"] != "127.0.0.1" {
		t.Fatalf("remote_ip = %v", record["remote_ip"])
	}
}
