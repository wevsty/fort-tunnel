package limit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fort-tunnel/internal/access"
	"fort-tunnel/internal/tunnel"
)

// testClock 是可手动推进的时钟。
type testClock struct {
	current atomic.Int64
}

// newTestClock 创建从指定时间开始的测试时钟。
func newTestClock(start time.Time) *testClock {
	clock := &testClock{}
	clock.current.Store(start.UnixNano())
	return clock
}

// Now 返回当前测试时间。
func (c *testClock) Now() time.Time {
	return time.Unix(0, c.current.Load())
}

// Advance 推进测试时间。
func (c *testClock) Advance(duration time.Duration) {
	c.current.Add(int64(duration))
}

// discardLogger 返回丢弃全部输出的日志器。
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// defaultOptions 返回测试用基础配置。
func defaultOptions(clock *testClock) Options {
	return Options{
		IPv4PrefixLen:   32,
		IPv6PrefixLen:   128,
		MaxTrackedIPs:   128,
		StateTTL:        time.Hour,
		CleanupInterval: time.Minute,
		Now:             clock.Now,
		Logger:          discardLogger(),
	}
}

// newController 创建测试用控制器。
func newController(t *testing.T, options Options) *Controller {
	t.Helper()
	controller, err := New(options)
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	return controller
}

// remoteAddr 构造测试用远端地址。
func remoteAddr(ip string) net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(ip), Port: 12345}
}

// mustAdmit 执行准入并返回凭据。
func mustAdmit(t *testing.T, controller *Controller, ip string, expectAuth bool) tunnel.AdmissionTicket {
	t.Helper()
	ticket, err := controller.Admit(remoteAddr(ip), expectAuth)
	if err != nil {
		t.Fatalf("Admit(%s) returned error: %v", ip, err)
	}
	return ticket
}

// captureLogger 返回 JSON 日志器与输出缓冲。
func captureLogger() (*slog.Logger, *bytes.Buffer) {
	var output bytes.Buffer
	return slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})), &output
}

// findLogRecord 查找指定 msg 的最后一条日志。
func findLogRecord(t *testing.T, output, message string) map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(output), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if lines[i] == "" {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &record); err != nil {
			t.Fatalf("decode log record: %v", err)
		}
		if record["msg"] == message {
			return record
		}
	}
	t.Fatalf("log message %q not found", message)
	return nil
}

// stateActive 返回指定键当前的活动连接数。
func stateActive(controller *Controller, key string) int {
	controller.mu.Lock()
	defer controller.mu.Unlock()
	current := controller.states[netip.MustParsePrefix(key)]
	if current == nil {
		return -1
	}
	return current.active
}

// TestWhitelistBypassesBlacklistAndPerIP 检查白名单绕过黑名单与按 IP 限制。
func TestWhitelistBypassesBlacklistAndPerIP(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.Whitelist = access.NewMatcher(mustPrefixes(t, "192.0.2.0/24"))
	options.Blacklist = access.NewMatcher(mustPrefixes(t, "192.0.2.0/24", "198.51.100.0/24"))
	options.MaxConnectionsPerIP = 1
	controller := newController(t, options)

	first := mustAdmit(t, controller, "192.0.2.1", false)
	second := mustAdmit(t, controller, "192.0.2.2", false)
	if len(controller.states) != 0 {
		t.Fatal("whitelisted connections must not create state")
	}

	first.Close()
	second.Close()
	if controller.active != 0 {
		t.Fatalf("active = %d, want 0", controller.active)
	}

	if _, err := controller.Admit(remoteAddr("198.51.100.1"), false); !errors.Is(err, ErrBlacklisted) {
		t.Fatalf("non-whitelisted blacklisted address error = %v", err)
	}
}

// TestWhitelistStillSubjectToGlobalLimit 检查白名单仍受全局连接上限约束。
func TestWhitelistStillSubjectToGlobalLimit(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.Whitelist = access.NewMatcher(mustPrefixes(t, "192.0.2.1"))
	options.MaxConnections = 1
	controller := newController(t, options)

	ticket := mustAdmit(t, controller, "192.0.2.1", false)
	if _, err := controller.Admit(remoteAddr("192.0.2.1"), false); !errors.Is(err, ErrMaxConnections) {
		t.Fatalf("second admission error = %v, want ErrMaxConnections", err)
	}
	ticket.Close()
}

// TestGlobalConnectionLimit 检查全局连接计数与释放。
func TestGlobalConnectionLimit(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.MaxConnections = 2
	controller := newController(t, options)

	first := mustAdmit(t, controller, "192.0.2.1", false)
	second := mustAdmit(t, controller, "192.0.2.2", false)
	if _, err := controller.Admit(remoteAddr("192.0.2.3"), false); !errors.Is(err, ErrMaxConnections) {
		t.Fatalf("third admission error = %v", err)
	}

	first.Close()
	third := mustAdmit(t, controller, "192.0.2.3", false)
	second.Close()
	third.Close()
	if controller.active != 0 {
		t.Fatalf("active = %d, want 0", controller.active)
	}
}

// TestPendingAuthLimit 检查待认证名额与 tcp 模式忽略。
func TestPendingAuthLimit(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.MaxConnections = 10
	options.MaxPendingAuth = 2
	controller := newController(t, options)

	first := mustAdmit(t, controller, "192.0.2.1", true)
	second := mustAdmit(t, controller, "192.0.2.2", true)
	if _, err := controller.Admit(remoteAddr("192.0.2.3"), true); !errors.Is(err, ErrMaxPendingAuth) {
		t.Fatalf("pending admission error = %v", err)
	}

	first.AuthSucceeded()
	third := mustAdmit(t, controller, "192.0.2.3", true)
	second.Close()
	third.AuthFailed("test")
	first.Close()
	third.Close()

	if controller.pending != 0 {
		t.Fatalf("pending = %d, want 0", controller.pending)
	}
	if controller.active != 0 {
		t.Fatalf("active = %d, want 0", controller.active)
	}

	tcpController := newController(t, options)
	tickets := make([]tunnel.AdmissionTicket, 0, 5)
	for i := 0; i < 5; i++ {
		ticket, err := tcpController.Admit(remoteAddr("198.51.100.1"), false)
		if err != nil {
			t.Fatalf("tcp admission returned error: %v", err)
		}
		tickets = append(tickets, ticket)
	}
	for _, ticket := range tickets {
		ticket.Close()
	}
}

// TestPerIPConnectionLimitAggregation 检查按前缀聚合的并发连接限制。
func TestPerIPConnectionLimitAggregation(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.MaxConnectionsPerIP = 2
	options.IPv4PrefixLen = 24
	controller := newController(t, options)

	first := mustAdmit(t, controller, "192.0.2.1", false)
	second := mustAdmit(t, controller, "192.0.2.2", false)
	if _, err := controller.Admit(remoteAddr("192.0.2.3"), false); !errors.Is(err, ErrMaxConnectionsPerIP) {
		t.Fatalf("aggregated admission error = %v", err)
	}
	other := mustAdmit(t, controller, "198.51.100.1", false)

	first.Close()
	third := mustAdmit(t, controller, "192.0.2.4", false)
	second.Close()
	third.Close()
	other.Close()
}

// TestIPv6PrefixAggregation 检查 IPv6 前缀聚合。
func TestIPv6PrefixAggregation(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.MaxConnectionsPerIP = 1
	options.IPv6PrefixLen = 64
	controller := newController(t, options)

	first := mustAdmit(t, controller, "2001:db8::1", false)
	if _, err := controller.Admit(remoteAddr("2001:db8::2"), false); !errors.Is(err, ErrMaxConnectionsPerIP) {
		t.Fatalf("aggregated IPv6 admission error = %v", err)
	}
	other := mustAdmit(t, controller, "2001:db8:1::1", false)
	first.Close()
	other.Close()
}

// TestNewConnectionRate 检查令牌桶速率与补充。
func TestNewConnectionRate(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.MaxNewConnectionsPerSecond = 2
	options.NewConnectionBurst = 0 // 自动取 max(1, rate) = 2
	controller := newController(t, options)

	first := mustAdmit(t, controller, "192.0.2.1", false)
	second := mustAdmit(t, controller, "192.0.2.1", false)
	if _, err := controller.Admit(remoteAddr("192.0.2.1"), false); !errors.Is(err, ErrNewConnectionRate) {
		t.Fatalf("rate admission error = %v", err)
	}

	clock.Advance(500 * time.Millisecond)
	third := mustAdmit(t, controller, "192.0.2.1", false)
	if _, err := controller.Admit(remoteAddr("192.0.2.1"), false); !errors.Is(err, ErrNewConnectionRate) {
		t.Fatalf("second rate admission error = %v", err)
	}

	clock.Advance(10 * time.Second)
	fourth := mustAdmit(t, controller, "192.0.2.1", false)
	fifth := mustAdmit(t, controller, "192.0.2.1", false)
	if _, err := controller.Admit(remoteAddr("192.0.2.1"), false); !errors.Is(err, ErrNewConnectionRate) {
		t.Fatalf("capped burst admission error = %v", err)
	}

	for _, ticket := range []tunnel.AdmissionTicket{first, second, third, fourth, fifth} {
		ticket.Close()
	}
}

// TestDynamicBlock 检查失败计数、动态拉黑和到期恢复。
func TestDynamicBlock(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.MaxConnections = 10
	options.DynamicBlock = DynamicBlockOptions{
		MaxFailures: 3,
		Window:      10 * time.Minute,
		Duration:    time.Minute,
	}
	controller := newController(t, options)

	for i := 0; i < 3; i++ {
		ticket := mustAdmit(t, controller, "192.0.2.1", true)
		ticket.AuthFailed("test_failure")
		ticket.Close()
	}

	if _, err := controller.Admit(remoteAddr("192.0.2.1"), true); !errors.Is(err, ErrBlocked) {
		t.Fatalf("blocked admission error = %v", err)
	}

	clock.Advance(61 * time.Second)
	recovered := mustAdmit(t, controller, "192.0.2.1", true)
	recovered.AuthSucceeded()
	recovered.Close()

	controller.mu.Lock()
	current := controller.states[netip.MustParsePrefix("192.0.2.1/32")]
	if current != nil && (len(current.failures) != 0 || !current.blockedUntil.IsZero()) {
		controller.mu.Unlock()
		t.Fatal("expired block should clear failures")
	}
	controller.mu.Unlock()
}

// TestAuthSuccessClearsFailures 检查认证成功清除失败计数。
func TestAuthSuccessClearsFailures(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.DynamicBlock = DynamicBlockOptions{
		MaxFailures: 3,
		Window:      10 * time.Minute,
		Duration:    time.Minute,
	}
	controller := newController(t, options)

	for i := 0; i < 2; i++ {
		ticket := mustAdmit(t, controller, "192.0.2.1", true)
		ticket.AuthFailed("test_failure")
		ticket.Close()
	}
	success := mustAdmit(t, controller, "192.0.2.1", true)
	success.AuthSucceeded()
	success.Close()

	for i := 0; i < 2; i++ {
		ticket := mustAdmit(t, controller, "192.0.2.1", true)
		ticket.AuthFailed("test_failure")
		ticket.Close()
	}
	// 成功已清空计数，2 次失败不应触发拉黑。
	next := mustAdmit(t, controller, "192.0.2.1", true)
	next.Close()
}

// TestWhitelistedFailuresNotCounted 检查白名单失败不计数。
func TestWhitelistedFailuresNotCounted(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.Whitelist = access.NewMatcher(mustPrefixes(t, "192.0.2.1"))
	options.DynamicBlock = DynamicBlockOptions{
		MaxFailures: 1,
		Window:      10 * time.Minute,
		Duration:    time.Minute,
	}
	controller := newController(t, options)

	for i := 0; i < 3; i++ {
		ticket := mustAdmit(t, controller, "192.0.2.1", true)
		ticket.AuthFailed("test_failure")
		ticket.Close()
	}
	if len(controller.states) != 0 {
		t.Fatal("whitelisted failures must not create state")
	}
	next := mustAdmit(t, controller, "192.0.2.1", true)
	next.Close()
}

// TestFailureWindowPruning 检查窗口过期失败被清理。
func TestFailureWindowPruning(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.DynamicBlock = DynamicBlockOptions{
		MaxFailures: 3,
		Window:      time.Minute,
		Duration:    time.Hour,
	}
	controller := newController(t, options)

	for i := 0; i < 2; i++ {
		ticket := mustAdmit(t, controller, "192.0.2.1", true)
		ticket.AuthFailed("test_failure")
		ticket.Close()
	}
	clock.Advance(2 * time.Minute)
	ticket := mustAdmit(t, controller, "192.0.2.1", true)
	ticket.AuthFailed("test_failure")
	ticket.Close()

	next := mustAdmit(t, controller, "192.0.2.1", true)
	next.Close()
}

// TestDynamicBlockLog 检查拉黑日志字段。
func TestDynamicBlockLog(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	logger, output := captureLogger()
	options := defaultOptions(clock)
	options.Logger = logger
	options.DynamicBlock = DynamicBlockOptions{
		MaxFailures: 2,
		Window:      time.Minute,
		Duration:    5 * time.Minute,
	}
	controller := newController(t, options)

	for i := 0; i < 2; i++ {
		ticket := mustAdmit(t, controller, "192.0.2.10", true)
		ticket.AuthFailed("asp_authentication_failure")
		ticket.Close()
	}

	record := findLogRecord(t, output.String(), "ip blocked")
	if record["event"] != "ip_blocked" {
		t.Fatalf("event = %v", record["event"])
	}
	if record["remote_ip"] != "192.0.2.10" {
		t.Fatalf("remote_ip = %v", record["remote_ip"])
	}
	if record["prefix"] != "192.0.2.10/32" {
		t.Fatalf("prefix = %v", record["prefix"])
	}
	if record["duration"] != "5m0s" {
		t.Fatalf("duration = %v", record["duration"])
	}
	if record["reason"] != "asp_authentication_failure" {
		t.Fatalf("reason = %v", record["reason"])
	}
}

// TestMaxTrackedIPsFIFO 检查状态表上限与 FIFO 淘汰。
func TestMaxTrackedIPsFIFO(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.MaxTrackedIPs = 2
	controller := newController(t, options)

	tickets := make([]tunnel.AdmissionTicket, 0, 3)
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"} {
		ticket := mustAdmit(t, controller, ip, false)
		tickets = append(tickets, ticket)
		ticket.Close()
	}
	if len(controller.states) != 2 {
		t.Fatalf("state count = %d, want 2", len(controller.states))
	}
	controller.mu.Lock()
	_, firstExists := controller.states[netip.MustParsePrefix("192.0.2.1/32")]
	_, thirdExists := controller.states[netip.MustParsePrefix("192.0.2.3/32")]
	controller.mu.Unlock()
	if firstExists || !thirdExists {
		t.Fatal("oldest state should be evicted")
	}
}

// TestEvictionDoesNotAffectNewGeneration 检查淘汰后旧凭据关闭不影响新状态。
func TestEvictionDoesNotAffectNewGeneration(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.MaxTrackedIPs = 1
	controller := newController(t, options)

	oldFirst := mustAdmit(t, controller, "192.0.2.1", false)
	second := mustAdmit(t, controller, "192.0.2.2", false)
	newFirst := mustAdmit(t, controller, "192.0.2.1", false)

	oldFirst.Close()
	if active := stateActive(controller, "192.0.2.1/32"); active != 1 {
		t.Fatalf("new generation active = %d, want 1", active)
	}

	newFirst.Close()
	if active := stateActive(controller, "192.0.2.1/32"); active != 0 {
		t.Fatalf("new generation active after close = %d, want 0", active)
	}
	second.Close()

	controller.mu.Lock()
	active := controller.active
	controller.mu.Unlock()
	if active != 0 {
		t.Fatalf("global active = %d, want 0", active)
	}
}

// TestCleanupStateTTL 检查空闲状态按 TTL 清理且活动状态保留。
func TestCleanupStateTTL(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.StateTTL = time.Minute
	controller := newController(t, options)

	idle := mustAdmit(t, controller, "192.0.2.1", false)
	idle.Close()
	active := mustAdmit(t, controller, "192.0.2.2", false)

	clock.Advance(2 * time.Minute)
	controller.mu.Lock()
	controller.cleanupLocked(clock.Now())
	controller.mu.Unlock()

	controller.mu.Lock()
	_, idleExists := controller.states[netip.MustParsePrefix("192.0.2.1/32")]
	_, activeExists := controller.states[netip.MustParsePrefix("192.0.2.2/32")]
	controller.mu.Unlock()
	if idleExists {
		t.Fatal("idle state should be removed")
	}
	if !activeExists {
		t.Fatal("active state should be retained")
	}
	active.Close()
}

// TestLongRunningStateBounded 检查长时间运行下状态表有界且计数非负。
func TestLongRunningStateBounded(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.MaxTrackedIPs = 16
	options.StateTTL = time.Minute
	controller := newController(t, options)

	for i := 0; i < 1000; i++ {
		// #nosec G115 -- i 限定在 0..999，按字节拆分用于构造测试地址。
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1})
		ticket, err := controller.Admit(&net.TCPAddr{IP: net.IP(ip.AsSlice()), Port: 1}, false)
		if err != nil {
			t.Fatalf("Admit returned error: %v", err)
		}
		ticket.Close()
		if i%50 == 0 {
			clock.Advance(10 * time.Second)
			controller.mu.Lock()
			controller.cleanupLocked(clock.Now())
			controller.mu.Unlock()
		}
	}

	controller.mu.Lock()
	defer controller.mu.Unlock()
	if len(controller.states) > options.MaxTrackedIPs {
		t.Fatalf("state count = %d, exceeded limit", len(controller.states))
	}
	if controller.active != 0 || controller.pending != 0 {
		t.Fatalf("active=%d pending=%d, want 0", controller.active, controller.pending)
	}
}

// TestTicketCloseIdempotent 检查 Close 幂等且计数不出现负数。
func TestTicketCloseIdempotent(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	controller := newController(t, defaultOptions(clock))

	ticket := mustAdmit(t, controller, "192.0.2.1", true)
	ticket.Close()
	ticket.Close()
	ticket.AuthFailed("late_failure")

	controller.mu.Lock()
	defer controller.mu.Unlock()
	if controller.active != 0 || controller.pending != 0 {
		t.Fatalf("active=%d pending=%d, want 0", controller.active, controller.pending)
	}
	current := controller.states[netip.MustParsePrefix("192.0.2.1/32")]
	if current != nil && current.active < 0 {
		t.Fatalf("state active = %d", current.active)
	}
}

// TestRejectedConnectionsDoNotCountFailures 检查全局拒绝不增加失败计数。
func TestRejectedConnectionsDoNotCountFailures(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.MaxConnections = 1
	options.DynamicBlock = DynamicBlockOptions{
		MaxFailures: 1,
		Window:      time.Minute,
		Duration:    time.Minute,
	}
	controller := newController(t, options)

	first := mustAdmit(t, controller, "192.0.2.1", true)
	if _, err := controller.Admit(remoteAddr("192.0.2.1"), true); !errors.Is(err, ErrMaxConnections) {
		t.Fatalf("second admission error = %v", err)
	}

	controller.mu.Lock()
	current := controller.states[netip.MustParsePrefix("192.0.2.1/32")]
	failures := len(current.failures)
	controller.mu.Unlock()
	if failures != 0 {
		t.Fatalf("failures = %d, want 0", failures)
	}
	first.Close()
}

// TestBlockedRejectionDoesNotCount 检查拉黑期间拒绝不增加失败计数。
func TestBlockedRejectionDoesNotCount(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.DynamicBlock = DynamicBlockOptions{
		MaxFailures: 2,
		Window:      time.Minute,
		Duration:    time.Minute,
	}
	controller := newController(t, options)

	for i := 0; i < 2; i++ {
		ticket := mustAdmit(t, controller, "192.0.2.1", true)
		ticket.AuthFailed("test_failure")
		ticket.Close()
	}
	if _, err := controller.Admit(remoteAddr("192.0.2.1"), true); !errors.Is(err, ErrBlocked) {
		t.Fatalf("blocked admission error = %v", err)
	}

	controller.mu.Lock()
	current := controller.states[netip.MustParsePrefix("192.0.2.1/32")]
	failures := len(current.failures)
	controller.mu.Unlock()
	if failures != 2 {
		t.Fatalf("failures = %d, want 2", failures)
	}
}

// TestIPv4MappedKeyUsesIPv4Prefix 检查 IPv4-mapped IPv6 使用 IPv4 限流键。
func TestIPv4MappedKeyUsesIPv4Prefix(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.MaxConnectionsPerIP = 1
	options.IPv4PrefixLen = 32
	controller := newController(t, options)

	first, err := controller.Admit(stringAddr("[::ffff:192.0.2.1]:1234"), false)
	if err != nil {
		t.Fatalf("mapped admission returned error: %v", err)
	}
	if _, err := controller.Admit(stringAddr("192.0.2.1:1234"), false); !errors.Is(err, ErrMaxConnectionsPerIP) {
		t.Fatalf("second admission error = %v", err)
	}
	if active := stateActive(controller, "192.0.2.1/32"); active != 1 {
		t.Fatalf("IPv4 state active = %d, want 1", active)
	}
	first.Close()
}

// TestStateTTLZeroDisablesIdleEviction 检查 state_ttl=0 时不按空闲时间删除。
func TestStateTTLZeroDisablesIdleEviction(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.StateTTL = 0
	controller := newController(t, options)

	ticket := mustAdmit(t, controller, "192.0.2.1", false)
	ticket.Close()
	clock.Advance(24 * time.Hour)
	controller.mu.Lock()
	controller.cleanupLocked(clock.Now())
	_, exists := controller.states[netip.MustParsePrefix("192.0.2.1/32")]
	controller.mu.Unlock()
	if !exists {
		t.Fatal("state should be retained when state_ttl is 0")
	}
}

// TestProtectedEvictionLogged 检查淘汰受保护条目时输出 debug 日志。
func TestProtectedEvictionLogged(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	logger, output := captureLogger()
	options := defaultOptions(clock)
	options.Logger = logger
	options.MaxTrackedIPs = 1
	controller := newController(t, options)

	first := mustAdmit(t, controller, "192.0.2.1", false)
	second := mustAdmit(t, controller, "192.0.2.2", false)

	record := findLogRecord(t, output.String(), "state evicted")
	if record["prefix"] != "192.0.2.1/32" {
		t.Fatalf("evicted prefix = %v", record["prefix"])
	}
	if record["protected"] != true {
		t.Fatalf("protected = %v", record["protected"])
	}
	first.Close()
	second.Close()
}

// stringAddr 是自定义 net.Addr，用于构造原始 IPv4-mapped 地址文本。
type stringAddr string

// Network 返回测试网络名。
func (a stringAddr) Network() string {
	return "tcp"
}

// String 返回原始地址文本。
func (a stringAddr) String() string {
	return string(a)
}

// mustPrefixes 解析测试用 IP/CIDR 列表。
func mustPrefixes(t *testing.T, values ...string) []netip.Prefix {
	t.Helper()
	prefixes, err := access.ParseList(values)
	if err != nil {
		t.Fatalf("ParseList returned error: %v", err)
	}
	return prefixes
}

// TestConcurrentAdmissionsAndCleanup 检查并发准入、失败、关闭与清理不会破坏计数或状态上限。
func TestConcurrentAdmissionsAndCleanup(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	options := defaultOptions(clock)
	options.MaxConnections = 64
	options.MaxPendingAuth = 16
	options.MaxConnectionsPerIP = 4
	options.MaxNewConnectionsPerSecond = 100
	options.NewConnectionBurst = 100
	options.MaxTrackedIPs = 32
	options.StateTTL = time.Minute
	options.CleanupInterval = 10 * time.Millisecond
	controller := newController(t, options)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go controller.Run(ctx)

	const (
		workers    = 32
		iterations = 50
	)
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				ip := fmt.Sprintf("198.51.%d.%d", worker%200, i%200)
				ticket, err := controller.Admit(remoteAddr(ip), true)
				if err != nil {
					continue
				}
				if i%2 == 0 {
					ticket.AuthFailed("concurrent_failure")
				} else {
					ticket.AuthSucceeded()
				}
				ticket.Close()
				clock.Advance(time.Millisecond)
			}
		}(worker)
	}
	wg.Wait()
	cancel()

	controller.mu.Lock()
	defer controller.mu.Unlock()
	if controller.active != 0 || controller.pending != 0 {
		t.Fatalf("active=%d pending=%d, want 0", controller.active, controller.pending)
	}
	if len(controller.states) > options.MaxTrackedIPs {
		t.Fatalf("state count = %d, exceeded %d", len(controller.states), options.MaxTrackedIPs)
	}
	for key, current := range controller.states {
		if current.active < 0 {
			t.Fatalf("negative active for %v: %d", key, current.active)
		}
		if len(current.failures) != 0 {
			t.Fatalf("unexpected failures for %v: %d", key, len(current.failures))
		}
	}
}

// TestRunStopsOnContext 检查清理协程受 ctx 控制。
func TestRunStopsOnContext(t *testing.T) {
	clock := newTestClock(time.Unix(1700000000, 0))
	controller := newController(t, defaultOptions(clock))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		controller.Run(ctx)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cleanup goroutine did not stop")
	}
}
