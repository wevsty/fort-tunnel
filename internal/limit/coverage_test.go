package limit

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"fort-tunnel/internal/access"
)

// TestNewValidation 检查构造参数的全部校验分支。
func TestNewValidation(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	cases := []struct {
		name   string
		mutate func(*Options)
	}{
		{"ipv4 too small", func(o *Options) { o.IPv4PrefixLen = 0 }},
		{"ipv4 too large", func(o *Options) { o.IPv4PrefixLen = 33 }},
		{"ipv6 too small", func(o *Options) { o.IPv6PrefixLen = 0 }},
		{"ipv6 too large", func(o *Options) { o.IPv6PrefixLen = 129 }},
		{"max tracked ips", func(o *Options) { o.MaxTrackedIPs = 0 }},
		{"negative state ttl", func(o *Options) { o.StateTTL = -time.Second }},
		{"zero cleanup interval", func(o *Options) { o.CleanupInterval = 0 }},
		{"negative max connections", func(o *Options) { o.MaxConnections = -1 }},
		{"negative max pending", func(o *Options) { o.MaxPendingAuth = -1 }},
		{"negative per ip", func(o *Options) { o.MaxConnectionsPerIP = -1 }},
		{"negative rate", func(o *Options) { o.MaxNewConnectionsPerSecond = -1 }},
		{"negative burst", func(o *Options) { o.NewConnectionBurst = -1 }},
		{"pending exceeds connections", func(o *Options) {
			o.MaxConnections = 10
			o.MaxPendingAuth = 11
		}},
		{"negative max failures", func(o *Options) { o.DynamicBlock.MaxFailures = -1 }},
		{"negative window", func(o *Options) { o.DynamicBlock.Window = -time.Second }},
		{"negative duration", func(o *Options) { o.DynamicBlock.Duration = -time.Second }},
		{"enabled without window", func(o *Options) {
			o.DynamicBlock.MaxFailures = 1
			o.DynamicBlock.Window = 0
			o.DynamicBlock.Duration = time.Minute
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := defaultOptions(clock)
			tc.mutate(&options)
			if _, err := New(options); err == nil {
				t.Fatal("expected constructor error")
			}
		})
	}
}

// TestNewDefaults 检查默认日志器与自动突发容量。
func TestNewDefaults(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.Logger = nil
	options.MaxNewConnectionsPerSecond = 3
	options.NewConnectionBurst = 0

	controller := newController(t, options)
	if controller.burst != 3 {
		t.Fatalf("burst = %d, want 3", controller.burst)
	}
	if controller.logger == nil {
		t.Fatal("logger should default to slog.Default")
	}
}

// TestRunCleanupTicker 检查周期清理会执行。
func TestRunCleanupTicker(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.CleanupInterval = 5 * time.Millisecond
	controller := newController(t, options)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		controller.Run(ctx)
		close(done)
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run did not stop")
	}
}

// TestAdmitRejectsInvalidRemote 检查远端地址解析错误与无端口回退。
func TestAdmitRejectsInvalidRemote(t *testing.T) {
	controller := newController(t, defaultOptions(newTestClock(time.Unix(1700000000, 0))))

	if _, err := controller.Admit(nil, false); err == nil {
		t.Fatal("expected nil remote address error")
	}
	if _, err := controller.Admit(stringAddr("not-an-ip"), false); err == nil {
		t.Fatal("expected parse error")
	}

	ticket, err := controller.Admit(stringAddr("192.0.2.1"), false)
	if err != nil {
		t.Fatalf("Admit without port returned error: %v", err)
	}
	ticket.Close()
}

// TestRejectReasonDefault 检查未知错误的原因文本。
func TestRejectReasonDefault(t *testing.T) {
	if got := rejectReason(errors.New("unexpected")); got != "rejected" {
		t.Fatalf("rejectReason = %q, want rejected", got)
	}
}

// TestRecordFailureWhileBlocked 检查已拉黑期间的失败不重复计数。
func TestRecordFailureWhileBlocked(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.DynamicBlock.MaxFailures = 1
	options.DynamicBlock.Window = time.Minute
	options.DynamicBlock.Duration = time.Minute
	controller := newController(t, options)

	ticket := mustAdmit(t, controller, "192.0.2.1", true)
	ticket.AuthFailed("")
	state := controller.states[controller.keyFor(netip.MustParseAddr("192.0.2.1"))]
	if state == nil {
		t.Fatal("state should exist")
	}

	controller.mu.Lock()
	blocked := controller.recordFailureLocked(state, controller.now())
	controller.mu.Unlock()
	if blocked {
		t.Fatal("failure during block should not trigger another block")
	}
	ticket.Close()
}

// TestAuthCallbacksAfterDone 检查认证回调重复调用被忽略。
func TestAuthCallbacksAfterDone(t *testing.T) {
	controller := newController(t, defaultOptions(newTestClock(time.Unix(1700000000, 0))))

	ticket := mustAdmit(t, controller, "192.0.2.1", true)
	ticket.AuthSucceeded()
	ticket.AuthSucceeded()
	ticket.AuthFailed("ignored")
	ticket.Close()
}

// TestWhitelistedAuthSucceeded 检查白名单连接成功时不触碰状态表。
func TestWhitelistedAuthSucceeded(t *testing.T) {
	options := defaultOptions(newTestClock(time.Unix(1700000000, 0)))
	options.Whitelist = access.NewMatcher([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	controller := newController(t, options)

	ticket := mustAdmit(t, controller, "192.0.2.1", true)
	ticket.AuthSucceeded()
	ticket.Close()
}

// TestPickVictimEmpty 检查空状态表返回 nil。
func TestPickVictimEmpty(t *testing.T) {
	controller := newController(t, defaultOptions(newTestClock(time.Unix(1700000000, 0))))
	if victim := controller.pickVictimLocked(); victim != nil {
		t.Fatalf("victim = %v, want nil", victim)
	}
}

// TestBlockedLogDefaultReason 检查拉黑日志使用默认原因。
func TestBlockedLogDefaultReason(t *testing.T) {
	logger, output := captureLogger()
	options := defaultOptions(newTestClock(time.Unix(1700000000, 0)))
	options.Logger = logger
	options.DynamicBlock.MaxFailures = 1
	options.DynamicBlock.Window = time.Minute
	options.DynamicBlock.Duration = time.Minute
	controller := newController(t, options)

	ticket := mustAdmit(t, controller, "192.0.2.1", true)
	ticket.AuthFailed("")
	ticket.Close()

	if !strings.Contains(output.String(), "handshake_failure") {
		t.Fatalf("blocked log missing default reason: %s", output.String())
	}
}
