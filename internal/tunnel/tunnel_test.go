package tunnel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
)

// discardLogger 返回丢弃全部输出的日志器。
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// testNode 表示一个在本地回环上运行的 Serve 实例。
type testNode struct {
	addr   string
	cancel context.CancelFunc
	done   chan error
}

// startNode 启动一个转发节点，target 为其后端或上游地址。
func startNode(t *testing.T, target string, idleTimeout time.Duration) *testNode {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	listener, err := Listen(ctx, "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatalf("Listen returned error: %v", err)
	}

	node := &testNode{
		addr:   listener.Addr().String(),
		cancel: cancel,
		done:   make(chan error, 1),
	}
	go func() {
		node.done <- Serve(ctx, ServeOptions{
			Listener:    listener,
			Dialer:      TCPDialer{Timeout: 2 * time.Second},
			Target:      target,
			IdleTimeout: idleTimeout,
			Logger:      discardLogger(),
		})
	}()
	t.Cleanup(cancel)
	return node
}

// stop 停止节点并等待 Serve 返回。
func (n *testNode) stop(t *testing.T) {
	t.Helper()
	n.cancel()
	select {
	case err := <-n.done:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop in time")
	}
}

// startEchoBackend 启动回环 echo 后端，返回其监听地址。
func startEchoBackend(t *testing.T) string {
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

// startChain 启动 echo 后端 -> 服务端节点 -> 客户端节点，返回客户端监听地址。
func startChain(t *testing.T, idleTimeout time.Duration) (string, *testNode, *testNode) {
	t.Helper()

	backendAddr := startEchoBackend(t)
	server := startNode(t, backendAddr, idleTimeout)
	client := startNode(t, server.addr, idleTimeout)
	return client.addr, server, client
}

// TestTCPEndToEnd 检查客户端监听端口经服务端转发到后端的完整链路。
func TestTCPEndToEnd(t *testing.T) {
	clientAddr, server, client := startChain(t, 0)

	conn, err := net.DialTimeout("tcp", clientAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial client listener: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}

	for _, message := range []string{"hello over tcp", "second message"} {
		if _, err := conn.Write([]byte(message)); err != nil {
			t.Fatalf("write %q: %v", message, err)
		}
		got := make([]byte, len(message))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("read echo of %q: %v", message, err)
		}
		if string(got) != message {
			t.Fatalf("echo = %q, want %q", got, message)
		}
	}

	_ = conn.Close()
	client.stop(t)
	server.stop(t)
}

// TestTCPEndToEndHalfClose 检查半关闭能跨两级转发传递到 echo 后端。
func TestTCPEndToEndHalfClose(t *testing.T) {
	clientAddr, server, client := startChain(t, 5*time.Second)

	conn, err := net.DialTimeout("tcp", clientAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial client listener: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}

	request := []byte("half-close request")
	if _, err := conn.Write(request); err != nil {
		t.Fatalf("write request: %v", err)
	}
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		t.Fatalf("connection is %T, want *net.TCPConn", conn)
	}
	if err := tcpConn.CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}

	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read all: %v", err)
	}
	if !bytes.Equal(got, request) {
		t.Fatalf("echo after half-close = %q, want %q", got, request)
	}

	_ = conn.Close()
	client.stop(t)
	server.stop(t)
}

// TestTCPEndToEndIdleTimeout 检查端到端链路上的空闲超时会关闭客户端连接。
func TestTCPEndToEndIdleTimeout(t *testing.T) {
	clientAddr, server, client := startChain(t, 150*time.Millisecond)

	conn, err := net.DialTimeout("tcp", clientAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial client listener: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}

	buffer := make([]byte, 1)
	if _, err := conn.Read(buffer); err == nil {
		t.Fatal("expected idle connection to be closed")
	} else {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			t.Fatalf("connection stayed open until test deadline: %v", err)
		}
	}

	_ = conn.Close()
	client.stop(t)
	server.stop(t)
}

// TestTCPEndToEndConcurrent 检查多个客户端连接可以同时经隧道转发。
func TestTCPEndToEndConcurrent(t *testing.T) {
	clientAddr, server, client := startChain(t, 0)

	const clientCount = 8
	results := make(chan error, clientCount)
	for i := 0; i < clientCount; i++ {
		go func(index int) {
			conn, err := net.DialTimeout("tcp", clientAddr, 5*time.Second)
			if err != nil {
				results <- fmt.Errorf("client %d dial: %w", index, err)
				return
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				results <- fmt.Errorf("client %d set deadline: %w", index, err)
				return
			}

			message := []byte(fmt.Sprintf("client-%d", index))
			if _, err := conn.Write(message); err != nil {
				results <- fmt.Errorf("client %d write: %w", index, err)
				return
			}
			got := make([]byte, len(message))
			if _, err := io.ReadFull(conn, got); err != nil {
				results <- fmt.Errorf("client %d read: %w", index, err)
				return
			}
			if !bytes.Equal(got, message) {
				results <- fmt.Errorf("client %d echo = %q, want %q", index, got, message)
				return
			}
			results <- nil
		}(i)
	}
	for i := 0; i < clientCount; i++ {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}

	client.stop(t)
	server.stop(t)
}

// TestServeStopsOnContextCancel 检查 ctx 取消后监听器停止且活动连接被关闭。
func TestServeStopsOnContextCancel(t *testing.T) {
	backendAddr := startEchoBackend(t)
	server := startNode(t, backendAddr, 0)

	conn, err := net.DialTimeout("tcp", server.addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial server: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatalf("read echo: %v", err)
	}

	server.stop(t)

	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buffer := make([]byte, 1)
	if _, err := conn.Read(buffer); err == nil {
		t.Fatal("expected active connection to be closed on shutdown")
	}
}

// TestServeClosesConnectionOnDialFailure 检查后端拨号失败时监听侧连接被关闭。
func TestServeClosesConnectionOnDialFailure(t *testing.T) {
	closedListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temporary: %v", err)
	}
	closedAddr := closedListener.Addr().String()
	if err := closedListener.Close(); err != nil {
		t.Fatalf("close temporary listener: %v", err)
	}

	server := startNode(t, closedAddr, 0)
	conn, err := net.DialTimeout("tcp", server.addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial server: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}

	buffer := make([]byte, 1)
	if _, err := conn.Read(buffer); err == nil {
		t.Fatal("expected connection to be closed after dial failure")
	}

	server.stop(t)
}

// TestTCPDialerReturnsError 检查拨号失败会返回带上下文的错误。
func TestTCPDialerReturnsError(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temporary: %v", err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("close temporary listener: %v", err)
	}

	dialer := TCPDialer{Timeout: time.Second}
	if _, err := dialer.DialContext(context.Background(), "tcp", address); err == nil {
		t.Fatal("expected dial error")
	}
}

// TestListenRejectsInvalidAddress 检查非法监听地址返回错误。
func TestListenRejectsInvalidAddress(t *testing.T) {
	if _, err := Listen(context.Background(), "not-an-address"); err == nil {
		t.Fatal("expected listen error")
	}
}

// TestTCPDialerDefaultsNetwork 检查未指定网络时按 tcp 拨号。
func TestTCPDialerDefaultsNetwork(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	accepted := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_ = conn.Close()
		}
		close(accepted)
	}()

	dialer := TCPDialer{Timeout: time.Second}
	conn, err := dialer.DialContext(context.Background(), "", listener.Addr().String())
	if err != nil {
		t.Fatalf("DialContext returned error: %v", err)
	}
	_ = conn.Close()
	<-accepted
}

// stubAddr 是测试用 net.Addr。
type stubAddr string

func (a stubAddr) Network() string { return "tcp" }
func (a stubAddr) String() string  { return string(a) }

// errorListener 是 Accept 直接返回错误的监听器。
type errorListener struct {
	err error
}

func (l errorListener) Accept() (net.Conn, error) { return nil, l.err }
func (l errorListener) Close() error              { return nil }
func (l errorListener) Addr() net.Addr            { return stubAddr("stub:1") }

// TestServeRejectsNilOptions 检查空监听器与空拨号器被拒绝。
func TestServeRejectsNilOptions(t *testing.T) {
	if err := Serve(context.Background(), ServeOptions{}); err == nil {
		t.Fatal("expected nil listener error")
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	if err := Serve(context.Background(), ServeOptions{Listener: listener}); err == nil {
		t.Fatal("expected nil dialer error")
	}
}

// TestServeReturnsAcceptError 检查 Accept 非上下文错误会返回。
func TestServeReturnsAcceptError(t *testing.T) {
	acceptErr := errors.New("accept failed")
	err := Serve(context.Background(), ServeOptions{
		Listener: errorListener{err: acceptErr},
		Dialer:   TCPDialer{},
		Logger:   discardLogger(),
	})
	if err == nil || !strings.Contains(err.Error(), "accept on") {
		t.Fatalf("Serve error = %v, want accept error", err)
	}
}

// TestServeDefaultLogger 检查未提供日志器时使用默认日志器。
func TestServeDefaultLogger(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ServeOptions{
			Listener: listener,
			Dialer:   TCPDialer{Timeout: time.Second},
			Target:   "127.0.0.1:1",
		})
	}()
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop in time")
	}
}
