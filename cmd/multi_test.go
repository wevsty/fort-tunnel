package cmd

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"fort-tunnel/internal/asptls"
	"fort-tunnel/internal/tunnel"
)

// trackingListener 记录 Close 是否被调用。
type trackingListener struct {
	addr   net.Addr
	closed bool
}

func (l *trackingListener) Accept() (net.Conn, error) { return nil, errors.New("not used") }
func (l *trackingListener) Close() error {
	l.closed = true
	return nil
}
func (l *trackingListener) Addr() net.Addr { return l.addr }

// TestIsWildcardListenAddress 检查通配监听地址识别。
func TestIsWildcardListenAddress(t *testing.T) {
	cases := map[string]bool{
		"0.0.0.0:80":     true,
		"[::]:80":        true,
		":80":            true,
		"127.0.0.1:80":   false,
		"[::1]:80":       false,
		"localhost:80":   false,
		"example.com:80": false,
		"bad":            false,
	}
	for address, want := range cases {
		if got := isWildcardListenAddress(address); got != want {
			t.Fatalf("isWildcardListenAddress(%q) = %v, want %v", address, got, want)
		}
	}
}

// TestRunWithMultipleListeners 检查多监听合并警告、client 通配警告以及准入控制器隔离。
func TestRunWithMultipleListeners(t *testing.T) {
	path := writeCmdConfig(t, `
listen:
  name: "legacy"
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "tcp"
listens:
  - name: "client"
    mode: client
    listen: "0.0.0.0:2222"
    connect: "server.example.com:2200"
    protocol: "tcp"
log:
  level: "info"
`)
	withConfigPath(t, path)

	var stderr bytesBuffer
	restore := captureStderr(t, &stderr)
	defer restore()

	var mu sync.Mutex
	guards := make([]tunnel.AdmissionController, 0, 2)
	serve := func(_ context.Context, options tunnel.ServeOptions) error {
		mu.Lock()
		guards = append(guards, options.Guard)
		mu.Unlock()
		return nil
	}
	listen := func(_ context.Context, address string) (tunnel.ConnListener, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ip := net.ParseIP(host)
		if ip == nil {
			ip = net.IPv4(127, 0, 0, 1)
		}
		return stubListener{addr: &net.TCPAddr{IP: ip, Port: mustPort(port)}}, nil
	}
	if err := runWith(context.Background(), listen, serve); err != nil {
		t.Fatalf("runWith returned error: %v", err)
	}
	if len(guards) != 2 {
		t.Fatalf("serve called %d times, want 2", len(guards))
	}
	serverGuards := 0
	clientGuards := 0
	for _, guard := range guards {
		if guard != nil {
			serverGuards++
		} else {
			clientGuards++
		}
	}
	if serverGuards != 1 || clientGuards != 1 {
		t.Fatalf("server guards = %d, client guards = %d", serverGuards, clientGuards)
	}
	logs := stderr.String()
	if !strings.Contains(logs, "both listen and listens are configured") {
		t.Fatalf("missing combined-listen warning: %s", logs)
	}
	if !strings.Contains(logs, "client tunnel listens on a wildcard address") {
		t.Fatalf("missing wildcard warning: %s", logs)
	}
	if !strings.Contains(logs, "service_name=legacy") || !strings.Contains(logs, "service_name=client") {
		t.Fatalf("missing service_name field: %s", logs)
	}
	for _, unwanted := range []string{"tunnel=", "mode=", "listen="} {
		if strings.Contains(logs, unwanted) {
			t.Fatalf("unexpected log field %q: %s", unwanted, logs)
		}
	}
}

// TestRunWithSharedGuardAcrossServers 检查多个 server 监听共享同一个准入控制器。
func TestRunWithSharedGuardAcrossServers(t *testing.T) {
	path := writeCmdConfig(t, `
listens:
  - name: "a"
    mode: server
    listen: "127.0.0.1:2200"
    connect: "127.0.0.1:22"
    protocol: "tcp"
  - name: "b"
    mode: server
    listen: "127.0.0.1:2201"
    connect: "127.0.0.1:23"
    protocol: "tcp"
log:
  level: "error"
`)
	var mu sync.Mutex
	guards := make([]tunnel.AdmissionController, 0, 2)
	if err := runWithStubs(t, path, func(_ context.Context, options tunnel.ServeOptions) error {
		mu.Lock()
		guards = append(guards, options.Guard)
		mu.Unlock()
		return nil
	}); err != nil {
		t.Fatalf("runWith returned error: %v", err)
	}
	if len(guards) != 2 || guards[0] == nil || guards[0] != guards[1] {
		t.Fatalf("unexpected guards: %#v", guards)
	}
}

// TestRunWithPartialListenErrorClosesOpened 检查部分监听失败时关闭已打开监听器。
func TestRunWithPartialListenErrorClosesOpened(t *testing.T) {
	path := writeCmdConfig(t, `
listens:
  - name: "a"
    mode: server
    listen: "127.0.0.1:2200"
    connect: "127.0.0.1:22"
    protocol: "tcp"
  - name: "b"
    mode: server
    listen: "127.0.0.1:2201"
    connect: "127.0.0.1:23"
    protocol: "tcp"
log:
  level: "error"
`)
	withConfigPath(t, path)
	first := &trackingListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2200}}
	calls := 0
	listen := func(context.Context, string) (tunnel.ConnListener, error) {
		calls++
		if calls == 1 {
			return first, nil
		}
		return nil, errors.New("bind failed")
	}
	serveCalled := false
	serve := func(context.Context, tunnel.ServeOptions) error {
		serveCalled = true
		return nil
	}
	if err := runWith(context.Background(), listen, serve); err == nil {
		t.Fatal("expected listen error")
	}
	if !first.closed {
		t.Fatal("opened listener was not closed")
	}
	if serveCalled {
		t.Fatal("serve should not be called when binding fails")
	}
}

// TestRunWithServeErrorCancelsOtherListeners 检查单个监听出错时取消其余监听。
func TestRunWithServeErrorCancelsOtherListeners(t *testing.T) {
	path := writeCmdConfig(t, `
listens:
  - name: "a"
    mode: server
    listen: "127.0.0.1:2200"
    connect: "127.0.0.1:22"
    protocol: "tcp"
  - name: "b"
    mode: server
    listen: "127.0.0.1:2201"
    connect: "127.0.0.1:23"
    protocol: "tcp"
log:
  level: "error"
`)
	withConfigPath(t, path)
	serveErr := errors.New("serve failed")
	canceled := make(chan struct{})
	listen := func(_ context.Context, address string) (tunnel.ConnListener, error) {
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		return stubListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: mustPort(port)}}, nil
	}
	serve := func(ctx context.Context, options tunnel.ServeOptions) error {
		if options.Target == "127.0.0.1:22" {
			return serveErr
		}
		<-ctx.Done()
		close(canceled)
		return nil
	}
	err := runWith(context.Background(), listen, serve)
	if !errors.Is(err, serveErr) || !strings.Contains(err.Error(), "serve server tunnel") {
		t.Fatalf("error = %v, want wrapped serve error", err)
	}
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("other listener was not canceled")
	}
}

// TestRunWithConnectorErrorWrapsTunnel 检查连接器构建错误带 tunnel 名称。
func TestRunWithConnectorErrorWrapsTunnel(t *testing.T) {
	original := newASPTLSServer
	t.Cleanup(func() { newASPTLSServer = original })
	constructorErr := errors.New("constructor failed")
	newASPTLSServer = func(asptls.ServerOptions) (*asptls.Server, error) {
		return nil, constructorErr
	}

	path := writeCmdConfig(t, `
listens:
  - name: "secure"
    mode: server
    listen: "127.0.0.1:2200"
    connect: "127.0.0.1:22"
    protocol: "asptls"
    users:
      - "alice:secret1"
log:
  level: "error"
`)
	err := runWithStubs(t, path, func(context.Context, tunnel.ServeOptions) error { return nil })
	if !errors.Is(err, constructorErr) || !strings.Contains(err.Error(), `tunnel "secure"`) {
		t.Fatalf("error = %v, want wrapped constructor error", err)
	}
}

// bytesBuffer 是测试用并发安全输出缓冲。
type bytesBuffer struct {
	mu   sync.Mutex
	data []byte
}

func (b *bytesBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data = append(b.data, p...)
	return len(p), nil
}

func (b *bytesBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.data)
}

// captureStderr 临时把 os.Stderr 重定向到缓冲区。
func captureStderr(t *testing.T, buffer *bytesBuffer) func() {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stderr
	os.Stderr = writer
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(buffer, reader)
		close(done)
	}()
	return func() {
		_ = writer.Close()
		os.Stderr = original
		<-done
		_ = reader.Close()
	}
}

// mustPort 把端口字符串转换为整数。
func mustPort(port string) int {
	value, err := strconv.Atoi(port)
	if err != nil {
		return 0
	}
	return value
}
