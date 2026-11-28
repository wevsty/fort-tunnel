package limit

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"fort-tunnel/internal/access"
	"fort-tunnel/internal/tunnel"
)

// TestBlacklistedConnectionRejectedBeforeBackend 检查黑名单连接不会拨后端。
func TestBlacklistedConnectionRejectedBeforeBackend(t *testing.T) {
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

	controller, err := New(Options{
		Blacklist:       access.NewMatcher(mustPrefixes(t, "127.0.0.1")),
		IPv4PrefixLen:   32,
		IPv6PrefixLen:   128,
		MaxTrackedIPs:   128,
		StateTTL:        time.Hour,
		CleanupInterval: time.Minute,
		Logger:          discardLogger(),
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go controller.Run(ctx)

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
			Guard:       controller,
			Logger:      discardLogger(),
		})
	}()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial tunnel: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buffer := make([]byte, 1)
	if _, err := conn.Read(buffer); err == nil {
		t.Fatal("expected blacklisted connection to be closed")
	}
	_ = conn.Close()

	time.Sleep(100 * time.Millisecond)
	if got := backendAccepts.Load(); got != 0 {
		t.Fatalf("backend accepted %d connections, want 0", got)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop")
	}
}
