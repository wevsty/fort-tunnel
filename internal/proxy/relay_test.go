package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// stubConn 是测试用的可控 net.Conn。
type stubConn struct {
	readData  []byte
	readErr   error
	writeErr  error
	blockRead bool
	closed    chan struct{}
	closeOnce sync.Once
}

// newStubConn 创建测试连接。
func newStubConn() *stubConn {
	return &stubConn{closed: make(chan struct{})}
}

func (c *stubConn) Read(p []byte) (int, error) {
	if c.blockRead {
		<-c.closed
		return 0, io.EOF
	}
	if len(c.readData) > 0 {
		n := copy(p, c.readData)
		c.readData = c.readData[n:]
		return n, nil
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	return 0, io.EOF
}

func (c *stubConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(p), nil
}

func (c *stubConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
	})
	return nil
}

func (c *stubConn) LocalAddr() net.Addr              { return nil }
func (c *stubConn) RemoteAddr() net.Addr             { return nil }
func (c *stubConn) SetDeadline(time.Time) error      { return nil }
func (c *stubConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubConn) SetWriteDeadline(time.Time) error { return nil }

// tcpPair 在 IPv4 本地回环创建一对已连接的 TCP 连接。
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
	})

	type acceptResult struct {
		conn *net.TCPConn
		err  error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			accepted <- acceptResult{err: err}
			return
		}
		accepted <- acceptResult{conn: conn.(*net.TCPConn)}
	}()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	raw, err := dialer.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	dialed := raw.(*net.TCPConn)
	t.Cleanup(func() {
		_ = dialed.Close()
	})

	result := <-accepted
	if result.err != nil {
		t.Fatalf("accept: %v", result.err)
	}
	t.Cleanup(func() {
		_ = result.conn.Close()
	})
	return dialed, result.conn
}

// startRelay 在两组回环连接之间启动 Relay，返回测试侧的两端。
func startRelay(t *testing.T, ctx context.Context, idleTimeout time.Duration) (*net.TCPConn, *net.TCPConn, <-chan error) {
	t.Helper()

	clientSide, relayClient := tcpPair(t)
	relayBackend, backendSide := tcpPair(t)

	done := make(chan error, 1)
	go func() {
		done <- Relay(ctx, relayClient, relayBackend, idleTimeout)
	}()

	deadline := time.Now().Add(10 * time.Second)
	if err := clientSide.SetDeadline(deadline); err != nil {
		t.Fatalf("set client deadline: %v", err)
	}
	if err := backendSide.SetDeadline(deadline); err != nil {
		t.Fatalf("set backend deadline: %v", err)
	}
	return clientSide, backendSide, done
}

// waitRelay 等待 Relay 返回并限制最长等待时间。
func waitRelay(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("relay did not return in time")
		return nil
	}
}

// TestRelayBidirectional 检查两个方向的数据都能正确转发。
func TestRelayBidirectional(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, backend, done := startRelay(t, ctx, 0)

	request := []byte("request from client")
	if _, err := client.Write(request); err != nil {
		t.Fatalf("client write: %v", err)
	}
	gotRequest := make([]byte, len(request))
	if _, err := io.ReadFull(backend, gotRequest); err != nil {
		t.Fatalf("backend read: %v", err)
	}
	if !bytes.Equal(gotRequest, request) {
		t.Fatalf("backend got %q, want %q", gotRequest, request)
	}

	response := []byte("response from backend")
	if _, err := backend.Write(response); err != nil {
		t.Fatalf("backend write: %v", err)
	}
	gotResponse := make([]byte, len(response))
	if _, err := io.ReadFull(client, gotResponse); err != nil {
		t.Fatalf("client read: %v", err)
	}
	if !bytes.Equal(gotResponse, response) {
		t.Fatalf("client got %q, want %q", gotResponse, response)
	}

	if err := client.CloseWrite(); err != nil {
		t.Fatalf("client close write: %v", err)
	}
	if err := backend.CloseWrite(); err != nil {
		t.Fatalf("backend close write: %v", err)
	}
	if err := waitRelay(t, done); err != nil {
		t.Fatalf("Relay returned error: %v", err)
	}
}

// TestRelayHalfClose 检查一端半关闭后另一个方向仍然可以继续传输。
func TestRelayHalfClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, backend, done := startRelay(t, ctx, 5*time.Second)

	request := []byte("half-close request")
	if _, err := client.Write(request); err != nil {
		t.Fatalf("client write: %v", err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatalf("client close write: %v", err)
	}

	gotRequest, err := io.ReadAll(backend)
	if err != nil {
		t.Fatalf("backend read all: %v", err)
	}
	if !bytes.Equal(gotRequest, request) {
		t.Fatalf("backend got %q, want %q", gotRequest, request)
	}

	response := []byte("response after half-close")
	if _, err := backend.Write(response); err != nil {
		t.Fatalf("backend write: %v", err)
	}
	if err := backend.CloseWrite(); err != nil {
		t.Fatalf("backend close write: %v", err)
	}

	gotResponse, err := io.ReadAll(client)
	if err != nil {
		t.Fatalf("client read all: %v", err)
	}
	if !bytes.Equal(gotResponse, response) {
		t.Fatalf("client got %q, want %q", gotResponse, response)
	}

	if err := waitRelay(t, done); err != nil {
		t.Fatalf("Relay returned error: %v", err)
	}
}

// TestRelayIdleTimeout 检查双向都没有数据时按 idleTimeout 结束。
func TestRelayIdleTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	_, _, done := startRelay(t, ctx, 100*time.Millisecond)

	err := waitRelay(t, done)
	if !errors.Is(err, ErrIdleTimeout) {
		t.Fatalf("Relay returned %v, want ErrIdleTimeout", err)
	}
}

// TestRelayContextCancel 检查 ctx 取消能立即结束阻塞的转发。
func TestRelayContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	_, _, done := startRelay(t, ctx, 0)
	cancel()

	err := waitRelay(t, done)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Relay returned %v, want context.Canceled", err)
	}
}

// TestRelayLargeTransfer 检查超过单次缓冲区的大块数据能完整转发。
func TestRelayLargeTransfer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client, backend, done := startRelay(t, ctx, 0)

	payload := bytes.Repeat([]byte("0123456789abcdef"), 64*1024)
	writeErr := make(chan error, 1)
	go func() {
		_, err := client.Write(payload)
		writeErr <- err
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(backend, got); err != nil {
		t.Fatalf("backend read: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("client write: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("large payload was corrupted during relay")
	}

	if err := client.CloseWrite(); err != nil {
		t.Fatalf("client close write: %v", err)
	}
	if err := backend.CloseWrite(); err != nil {
		t.Fatalf("backend close write: %v", err)
	}
	if err := waitRelay(t, done); err != nil {
		t.Fatalf("Relay returned error: %v", err)
	}
}

// TestRelayIdleResetsOnTraffic 检查任一方向有流量时不会触发空闲超时。
func TestRelayIdleResetsOnTraffic(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	idleTimeout := 400 * time.Millisecond
	client, backend, done := startRelay(t, ctx, idleTimeout)

	for i := 0; i < 4; i++ {
		message := []byte(fmt.Sprintf("message-%d", i))
		if _, err := client.Write(message); err != nil {
			t.Fatalf("client write: %v", err)
		}
		got := make([]byte, len(message))
		if _, err := io.ReadFull(backend, got); err != nil {
			t.Fatalf("backend read: %v", err)
		}
		if !bytes.Equal(got, message) {
			t.Fatalf("backend got %q, want %q", got, message)
		}
		time.Sleep(idleTimeout / 2)
	}

	select {
	case err := <-done:
		t.Fatalf("Relay ended during active traffic: %v", err)
	default:
	}

	if err := client.CloseWrite(); err != nil {
		t.Fatalf("client close write: %v", err)
	}
	if err := backend.CloseWrite(); err != nil {
		t.Fatalf("backend close write: %v", err)
	}
	if err := waitRelay(t, done); err != nil {
		t.Fatalf("Relay returned error: %v", err)
	}
}

// TestCopyConnWriteError 检查写入失败时返回带上下文的错误。
func TestCopyConnWriteError(t *testing.T) {
	src := newStubConn()
	src.readData = []byte("payload")
	dst := newStubConn()
	dst.writeErr = errors.New("write failed")

	err := copyConn(dst, src, nil)
	if err == nil || !strings.Contains(err.Error(), "relay write") {
		t.Fatalf("copyConn error = %v, want relay write error", err)
	}
}

// TestRelayReturnsFirstError 检查一个方向出错时 Relay 返回该错误。
func TestRelayReturnsFirstError(t *testing.T) {
	readErr := errors.New("read failed")
	a := newStubConn()
	a.readErr = readErr
	b := newStubConn()
	b.blockRead = true

	err := Relay(context.Background(), a, b, 0)
	if !errors.Is(err, readErr) {
		t.Fatalf("Relay error = %v, want %v", err, readErr)
	}
}
