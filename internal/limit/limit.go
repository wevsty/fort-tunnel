package limit

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"

	"fort-tunnel/internal/tunnel"
)

var (
	// ErrBlacklisted 表示远端地址命中静态黑名单。
	ErrBlacklisted = errors.New("remote ip is blacklisted")
	// ErrBlocked 表示远端地址处于动态拉黑状态。
	ErrBlocked = errors.New("remote ip is dynamically blocked")
	// ErrMaxConnections 表示达到全局活动连接上限。
	ErrMaxConnections = errors.New("maximum connections reached")
	// ErrMaxPendingAuth 表示达到全局待认证连接上限。
	ErrMaxPendingAuth = errors.New("maximum pending authentication reached")
	// ErrMaxConnectionsPerIP 表示达到每 IP 并发连接上限。
	ErrMaxConnectionsPerIP = errors.New("per-ip connection limit reached")
	// ErrNewConnectionRate 表示超过每 IP 新建连接速率。
	ErrNewConnectionRate = errors.New("per-ip new connection rate exceeded")
)

const (
	// rejectLogInterval 限制高频拒绝日志的输出频率。
	rejectLogInterval = time.Second
)

// Matcher 判断地址是否命中名单。
type Matcher interface {
	Contains(addr netip.Addr) bool
}

// DynamicBlockOptions 配置失败窗口与动态拉黑。
type DynamicBlockOptions struct {
	MaxFailures int
	Window      time.Duration
	Duration    time.Duration
}

// Options 配置限流控制器。
type Options struct {
	Whitelist                  Matcher
	Blacklist                  Matcher
	MaxConnections             int
	MaxPendingAuth             int
	MaxConnectionsPerIP        int
	MaxNewConnectionsPerSecond int
	NewConnectionBurst         int
	DynamicBlock               DynamicBlockOptions
	IPv4PrefixLen              int
	IPv6PrefixLen              int
	MaxTrackedIPs              int
	StateTTL                   time.Duration
	CleanupInterval            time.Duration
	Now                        func() time.Time
	Logger                     *slog.Logger
}

// Controller 实现连接准入、限流、失败计数和动态拉黑。
type Controller struct {
	whitelist Matcher
	blacklist Matcher

	maxConnections      int
	maxPendingAuth      int
	maxConnectionsPerIP int
	rate                int
	burst               int
	dynamic             DynamicBlockOptions
	ipv4PrefixLen       int
	ipv6PrefixLen       int
	maxTrackedIPs       int
	stateTTL            time.Duration
	cleanupInterval     time.Duration
	now                 func() time.Time
	logger              *slog.Logger

	mu             sync.Mutex
	states         map[netip.Prefix]*state
	order          *list.List
	active         int
	pending        int
	nextGeneration uint64
	rejectLog      map[string]time.Time
}

// state 保存单个聚合 IP 键的运行状态。
type state struct {
	key          netip.Prefix
	generation   uint64
	lastSeen     time.Time
	active       int
	failures     []time.Time
	blockedUntil time.Time
	tokens       float64
	lastRefill   time.Time
	element      *list.Element
}

// ticket 表示一次已准入连接。
type ticket struct {
	controller  *Controller
	addr        netip.Addr
	key         netip.Prefix
	generation  uint64
	whitelisted bool
	active      bool
	pending     bool
	pendingDone bool
	authDone    bool
	closed      bool
}

var (
	_ tunnel.AdmissionController = (*Controller)(nil)
	_ tunnel.AdmissionTicket     = (*ticket)(nil)
)

// New 创建限流控制器。
func New(options Options) (*Controller, error) {
	if options.IPv4PrefixLen < 1 || options.IPv4PrefixLen > 32 {
		return nil, fmt.Errorf("ipv4 prefix length must be between 1 and 32")
	}
	if options.IPv6PrefixLen < 1 || options.IPv6PrefixLen > 128 {
		return nil, fmt.Errorf("ipv6 prefix length must be between 1 and 128")
	}
	if options.MaxTrackedIPs <= 0 {
		return nil, fmt.Errorf("max tracked ips must be positive")
	}
	if options.StateTTL < 0 {
		return nil, fmt.Errorf("state ttl must not be negative")
	}
	if options.CleanupInterval <= 0 {
		return nil, fmt.Errorf("cleanup interval must be positive")
	}
	if options.MaxConnections < 0 || options.MaxPendingAuth < 0 || options.MaxConnectionsPerIP < 0 {
		return nil, fmt.Errorf("connection limits must not be negative")
	}
	if options.MaxNewConnectionsPerSecond < 0 || options.NewConnectionBurst < 0 {
		return nil, fmt.Errorf("rate limits must not be negative")
	}
	if options.MaxConnections > 0 && options.MaxPendingAuth > 0 && options.MaxPendingAuth > options.MaxConnections {
		return nil, fmt.Errorf("max pending auth must not exceed max connections")
	}
	if options.DynamicBlock.MaxFailures < 0 {
		return nil, fmt.Errorf("dynamic block max failures must not be negative")
	}
	if options.DynamicBlock.Window < 0 || options.DynamicBlock.Duration < 0 {
		return nil, fmt.Errorf("dynamic block durations must not be negative")
	}
	if options.DynamicBlock.MaxFailures > 0 {
		if options.DynamicBlock.Window <= 0 || options.DynamicBlock.Duration <= 0 {
			return nil, fmt.Errorf("dynamic block window and duration must be positive")
		}
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}

	burst := options.NewConnectionBurst
	if options.MaxNewConnectionsPerSecond > 0 && burst == 0 {
		burst = max(1, options.MaxNewConnectionsPerSecond)
	}
	if burst < 1 {
		burst = 1
	}

	return &Controller{
		whitelist:           options.Whitelist,
		blacklist:           options.Blacklist,
		maxConnections:      options.MaxConnections,
		maxPendingAuth:      options.MaxPendingAuth,
		maxConnectionsPerIP: options.MaxConnectionsPerIP,
		rate:                options.MaxNewConnectionsPerSecond,
		burst:               burst,
		dynamic:             options.DynamicBlock,
		ipv4PrefixLen:       options.IPv4PrefixLen,
		ipv6PrefixLen:       options.IPv6PrefixLen,
		maxTrackedIPs:       options.MaxTrackedIPs,
		stateTTL:            options.StateTTL,
		cleanupInterval:     options.CleanupInterval,
		now:                 options.Now,
		logger:              options.Logger,
		states:              make(map[netip.Prefix]*state),
		order:               list.New(),
		rejectLog:           make(map[string]time.Time),
	}, nil
}

// Run 启动周期清理，直到 ctx 取消。
func (c *Controller) Run(ctx context.Context) {
	ticker := time.NewTicker(c.cleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.mu.Lock()
			c.cleanupLocked(c.now())
			c.mu.Unlock()
		}
	}
}

// Admit 执行新连接准入检查，成功时返回需要关闭的凭据。
func (c *Controller) Admit(remote net.Addr, expectAuth bool) (tunnel.AdmissionTicket, error) {
	addr, err := parseRemoteAddr(remote)
	if err != nil {
		return nil, err
	}
	key := c.keyFor(addr)
	whitelisted := c.whitelist != nil && c.whitelist.Contains(addr)
	now := c.now()

	c.mu.Lock()
	admission, admitErr, evicted, protected := c.admitLocked(addr, key, whitelisted, expectAuth, now)
	c.mu.Unlock()

	if protected {
		c.logger.Debug("state evicted",
			"prefix", evicted.String(),
			"protected", true,
		)
	}
	if admitErr != nil {
		c.logReject(now, addr, key, rejectReason(admitErr))
		return nil, admitErr
	}
	return admission, nil
}

// admitLocked 在持锁状态下完成全部检查与计数提交。
func (c *Controller) admitLocked(addr netip.Addr, key netip.Prefix, whitelisted, expectAuth bool, now time.Time) (*ticket, error, netip.Prefix, bool) {
	if !whitelisted {
		if c.blacklist != nil && c.blacklist.Contains(addr) {
			return nil, ErrBlacklisted, netip.Prefix{}, false
		}
		if existing := c.states[key]; existing != nil {
			c.expireLocked(existing, now)
			if now.Before(existing.blockedUntil) {
				return nil, ErrBlocked, netip.Prefix{}, false
			}
		}
	}

	if c.maxConnections > 0 && c.active >= c.maxConnections {
		return nil, ErrMaxConnections, netip.Prefix{}, false
	}

	var current *state
	var created bool
	var evicted netip.Prefix
	var protected bool
	if !whitelisted {
		current, created, evicted, protected = c.stateForLocked(key, now)
		c.refillLocked(current, now)

		if c.maxConnectionsPerIP > 0 && current.active >= c.maxConnectionsPerIP {
			if created {
				c.removeStateLocked(current)
			}
			return nil, ErrMaxConnectionsPerIP, evicted, protected
		}
		if c.rate > 0 && current.tokens < 1 {
			if created {
				c.removeStateLocked(current)
			}
			return nil, ErrNewConnectionRate, evicted, protected
		}
	}

	if expectAuth && c.maxPendingAuth > 0 && c.pending >= c.maxPendingAuth {
		if created && current != nil {
			c.removeStateLocked(current)
		}
		return nil, ErrMaxPendingAuth, evicted, protected
	}

	c.active++
	if expectAuth {
		c.pending++
	}

	admission := &ticket{
		controller:  c,
		addr:        addr,
		key:         key,
		whitelisted: whitelisted,
		active:      true,
		pending:     expectAuth,
	}
	if current != nil {
		admission.generation = current.generation
		current.active++
		current.lastSeen = now
		if c.rate > 0 {
			current.tokens--
		}
	}
	return admission, nil, evicted, protected
}

// stateForLocked 查找或创建状态条目，必要时执行清理与 FIFO 淘汰。
func (c *Controller) stateForLocked(key netip.Prefix, now time.Time) (*state, bool, netip.Prefix, bool) {
	if existing := c.states[key]; existing != nil {
		return existing, false, netip.Prefix{}, false
	}

	if len(c.states) >= c.maxTrackedIPs {
		c.cleanupLocked(now)
	}

	var evicted netip.Prefix
	var protected bool
	for len(c.states) >= c.maxTrackedIPs {
		victim := c.pickVictimLocked()
		if victim == nil {
			break
		}
		if victim.active > 0 || len(victim.failures) > 0 || !victim.blockedUntil.IsZero() {
			evicted = victim.key
			protected = true
		}
		c.removeStateLocked(victim)
	}

	c.nextGeneration++
	created := &state{
		key:        key,
		generation: c.nextGeneration,
		lastSeen:   now,
		tokens:     float64(c.burst),
		lastRefill: now,
	}
	created.element = c.order.PushBack(created)
	c.states[key] = created
	return created, true, evicted, protected
}

// pickVictimLocked 优先选择未受保护的最旧条目，否则选择最旧条目。
func (c *Controller) pickVictimLocked() *state {
	for element := c.order.Front(); element != nil; element = element.Next() {
		candidate := element.Value.(*state)
		if candidate.active == 0 && len(candidate.failures) == 0 && candidate.blockedUntil.IsZero() {
			return candidate
		}
	}
	if front := c.order.Front(); front != nil {
		return front.Value.(*state)
	}
	return nil
}

// removeStateLocked 从状态表和 FIFO 链表中删除条目。
func (c *Controller) removeStateLocked(target *state) {
	delete(c.states, target.key)
	if target.element != nil {
		c.order.Remove(target.element)
		target.element = nil
	}
}

// cleanupLocked 清理过期失败、到期拉黑和空闲条目。
func (c *Controller) cleanupLocked(now time.Time) {
	for element := c.order.Front(); element != nil; {
		next := element.Next()
		current := element.Value.(*state)
		c.expireLocked(current, now)
		c.pruneFailuresLocked(current, now)
		if current.active == 0 &&
			len(current.failures) == 0 &&
			current.blockedUntil.IsZero() &&
			c.stateTTL > 0 &&
			now.Sub(current.lastSeen) > c.stateTTL {
			c.removeStateLocked(current)
		}
		element = next
	}
}

// expireLocked 在拉黑到期时清除拉黑状态与失败计数。
func (c *Controller) expireLocked(current *state, now time.Time) {
	if current.blockedUntil.IsZero() || now.Before(current.blockedUntil) {
		return
	}
	current.blockedUntil = time.Time{}
	current.failures = nil
}

// pruneFailuresLocked 删除失败窗口之外的记录。
func (c *Controller) pruneFailuresLocked(current *state, now time.Time) {
	if c.dynamic.MaxFailures == 0 {
		current.failures = nil
		return
	}
	cutoff := now.Add(-c.dynamic.Window)
	first := 0
	for first < len(current.failures) && !current.failures[first].After(cutoff) {
		first++
	}
	if first > 0 {
		current.failures = append([]time.Time(nil), current.failures[first:]...)
	}
}

// refillLocked 按时间补充令牌桶。
func (c *Controller) refillLocked(current *state, now time.Time) {
	if c.rate <= 0 {
		return
	}
	elapsed := now.Sub(current.lastRefill).Seconds()
	if elapsed <= 0 {
		return
	}
	current.tokens = math.Min(float64(c.burst), current.tokens+elapsed*float64(c.rate))
	current.lastRefill = now
}

// recordFailureLocked 记录一次认证失败，返回是否触发动态拉黑。
func (c *Controller) recordFailureLocked(current *state, now time.Time) bool {
	current.lastSeen = now
	if c.dynamic.MaxFailures == 0 {
		return false
	}
	if !current.blockedUntil.IsZero() && now.Before(current.blockedUntil) {
		return false
	}

	c.expireLocked(current, now)
	c.pruneFailuresLocked(current, now)
	current.failures = append(current.failures, now)
	if len(current.failures) > c.dynamic.MaxFailures {
		current.failures = current.failures[len(current.failures)-c.dynamic.MaxFailures:]
	}
	if len(current.failures) >= c.dynamic.MaxFailures {
		current.blockedUntil = now.Add(c.dynamic.Duration)
		return true
	}
	return false
}

// keyFor 把地址归一化为限流键前缀。
func (c *Controller) keyFor(addr netip.Addr) netip.Prefix {
	bits := c.ipv6PrefixLen
	if addr.Is4() {
		bits = c.ipv4PrefixLen
	}
	return netip.PrefixFrom(addr, bits).Masked()
}

// parseRemoteAddr 从 net.Addr 提取裸 IP。
func parseRemoteAddr(remote net.Addr) (netip.Addr, error) {
	if remote == nil {
		return netip.Addr{}, fmt.Errorf("remote address is nil")
	}
	text := remote.String()
	host, _, err := net.SplitHostPort(text)
	if err != nil {
		host = text
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse remote address %q: %w", text, err)
	}
	return addr.Unmap().WithZone(""), nil
}

// rejectReason 把准入错误映射为日志原因。
func rejectReason(err error) string {
	switch {
	case errors.Is(err, ErrBlacklisted):
		return "blacklist"
	case errors.Is(err, ErrBlocked):
		return "dynamic_block"
	case errors.Is(err, ErrMaxConnections):
		return "max_connections"
	case errors.Is(err, ErrMaxPendingAuth):
		return "max_pending_auth"
	case errors.Is(err, ErrMaxConnectionsPerIP):
		return "max_connections_per_ip"
	case errors.Is(err, ErrNewConnectionRate):
		return "max_new_connections_per_second"
	default:
		return "rejected"
	}
}

// logReject 对高频准入拒绝日志限速。
func (c *Controller) logReject(now time.Time, addr netip.Addr, key netip.Prefix, reason string) {
	c.mu.Lock()
	last, exists := c.rejectLog[reason]
	if exists && now.Sub(last) < rejectLogInterval {
		c.mu.Unlock()
		return
	}
	c.rejectLog[reason] = now
	c.mu.Unlock()

	c.logger.Warn("connection rejected",
		"remote_ip", addr.String(),
		"prefix", key.String(),
		"reason", reason,
	)
}

// AuthSucceeded 释放待认证名额并清除失败计数。
func (t *ticket) AuthSucceeded() {
	controller := t.controller
	controller.mu.Lock()
	defer controller.mu.Unlock()

	if t.closed || t.authDone {
		return
	}
	t.authDone = true
	t.releasePendingLocked()

	if t.whitelisted {
		return
	}
	if current := controller.states[t.key]; current != nil && current.generation == t.generation {
		current.failures = nil
		current.lastSeen = controller.now()
	}
}

// AuthFailed 释放待认证名额并记录失败，必要时动态拉黑。
func (t *ticket) AuthFailed(reason string) {
	controller := t.controller
	controller.mu.Lock()
	if t.closed || t.authDone {
		controller.mu.Unlock()
		return
	}
	t.authDone = true
	t.releasePendingLocked()

	blocked := false
	if !t.whitelisted {
		if current := controller.states[t.key]; current != nil && current.generation == t.generation {
			blocked = controller.recordFailureLocked(current, controller.now())
		}
	}
	controller.mu.Unlock()

	if blocked {
		if reason == "" {
			reason = "handshake_failure"
		}
		controller.logger.Warn("ip blocked",
			"event", "ip_blocked",
			"remote_ip", t.addr.String(),
			"prefix", t.key.String(),
			"duration", controller.dynamic.Duration.String(),
			"reason", reason,
		)
	}
}

// Close 释放全局与每 IP 连接计数，必须幂等。
func (t *ticket) Close() {
	controller := t.controller
	controller.mu.Lock()
	defer controller.mu.Unlock()

	if t.closed {
		return
	}
	t.closed = true
	t.releasePendingLocked()

	if t.active {
		if controller.active > 0 {
			controller.active--
		}
		t.active = false
	}
	if t.whitelisted {
		return
	}
	if current := controller.states[t.key]; current != nil && current.generation == t.generation {
		if current.active > 0 {
			current.active--
		}
		current.lastSeen = controller.now()
	}
}

// releasePendingLocked 幂等释放待认证名额。
func (t *ticket) releasePendingLocked() {
	if !t.pending || t.pendingDone {
		return
	}
	if t.controller.pending > 0 {
		t.controller.pending--
	}
	t.pendingDone = true
}
