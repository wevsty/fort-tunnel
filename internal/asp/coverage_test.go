package asp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"fort-tunnel/internal/auth"
)

// TestReplayCacheMemoryEstimate 检查重放缓存满载内存估算与溢出饱和。
func TestReplayCacheMemoryEstimate(t *testing.T) {
	if got := ReplayCacheMemoryEstimate(0); got != 0 {
		t.Fatalf("estimate(0) = %d, want 0", got)
	}
	if got := ReplayCacheMemoryEstimate(-1); got != 0 {
		t.Fatalf("estimate(-1) = %d, want 0", got)
	}
	if got := ReplayCacheMemoryEstimate(1); got != ReplayCacheEntryBytes {
		t.Fatalf("estimate(1) = %d, want %d", got, ReplayCacheEntryBytes)
	}

	defaultEstimate := int64(DefaultReplayCacheCapacity) * ReplayCacheEntryBytes
	if got := ReplayCacheMemoryEstimate(DefaultReplayCacheCapacity); got != defaultEstimate {
		t.Fatalf("estimate(default) = %d, want %d", got, defaultEstimate)
	}
	// 默认容量必须远低于预算，否则默认配置会在启动时误告警。
	if defaultEstimate >= ReplayCacheMemoryBudget {
		t.Fatalf("default estimate %d reaches budget %d", defaultEstimate, ReplayCacheMemoryBudget)
	}

	// 超大容量必须饱和到 MaxInt64，不能回绕成负数而漏掉告警。
	maxInt := int(^uint(0) >> 1)
	if int64(maxInt) > math.MaxInt64/ReplayCacheEntryBytes {
		if got := ReplayCacheMemoryEstimate(maxInt); got != math.MaxInt64 {
			t.Fatalf("estimate(max int) = %d, want %d", got, math.MaxInt64)
		}
	}
}

// testAddr 是测试用的裸 net.Addr。
type testAddr string

// Network 返回固定网络名。
func (a testAddr) Network() string { return "tcp" }

// String 返回测试指定的地址文本。
func (a testAddr) String() string { return string(a) }

// errorReader 在读取时固定返回错误。
type errorReader struct {
	err error
}

// Read 返回预设错误。
func (r errorReader) Read([]byte) (int, error) { return 0, r.err }

// fakeConn 是支持注入读、写与期限错误的 net.Conn。
type fakeConn struct {
	remote          net.Addr
	readBuf         bytes.Buffer
	readErr         error
	writeErr        error
	closeErr        error
	setReadErrs     []error
	setWriteErrs    []error
	setDeadlineErrs []error
}

// Read 优先读取缓冲区，其次返回预设错误。
func (c *fakeConn) Read(p []byte) (int, error) {
	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(p)
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	return 0, io.EOF
}

// Write 返回预设错误或接受全部字节。
func (c *fakeConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(p), nil
}

// Close 返回预设错误。
func (c *fakeConn) Close() error { return c.closeErr }

// LocalAddr 返回空地址。
func (c *fakeConn) LocalAddr() net.Addr { return nil }

// RemoteAddr 返回测试指定的对端地址。
func (c *fakeConn) RemoteAddr() net.Addr { return c.remote }

// SetDeadline 按预设序列返回错误。
func (c *fakeConn) SetDeadline(time.Time) error {
	return nextInjectedError(&c.setDeadlineErrs)
}

// SetReadDeadline 按预设序列返回错误。
func (c *fakeConn) SetReadDeadline(time.Time) error {
	return nextInjectedError(&c.setReadErrs)
}

// SetWriteDeadline 按预设序列返回错误。
func (c *fakeConn) SetWriteDeadline(time.Time) error {
	return nextInjectedError(&c.setWriteErrs)
}

// nextInjectedError 取出下一个预设错误。
func nextInjectedError(errs *[]error) error {
	if len(*errs) == 0 {
		return nil
	}
	err := (*errs)[0]
	*errs = (*errs)[1:]
	return err
}

// blockingWriteConn 在 Write 时阻塞，直到 Close 或测试放行。
type blockingWriteConn struct {
	fakeConn
	started chan struct{}
	unblock chan struct{}
	once    sync.Once
}

// Write 通知已开始写入并等待放行。
func (c *blockingWriteConn) Write([]byte) (int, error) {
	c.once.Do(func() { close(c.started) })
	<-c.unblock
	return 0, errors.New("write aborted")
}

// Close 放行阻塞中的 Write。
func (c *blockingWriteConn) Close() error {
	select {
	case <-c.unblock:
	default:
		close(c.unblock)
	}
	return nil
}

// TestNewAuthenticatorValidation 检查认证器构造参数校验与默认值。
func TestNewAuthenticatorValidation(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	registry := mustRegistry(t, spec, []auth.User{{Name: "alice", Secret: "alice-secret"}})
	base := AuthenticatorOptions{
		Hash:        spec,
		Registry:    registry,
		Protocol:    "asp",
		AcceptTime:  time.Minute,
		AuthTimeout: time.Second,
	}

	cases := []struct {
		name   string
		mutate func(*AuthenticatorOptions)
	}{
		{"invalid hash", func(o *AuthenticatorOptions) { o.Hash = HashSpec{} }},
		{"nil registry", func(o *AuthenticatorOptions) { o.Registry = nil }},
		{"invalid protocol", func(o *AuthenticatorOptions) { o.Protocol = "tls" }},
		{"zero accept time", func(o *AuthenticatorOptions) { o.AcceptTime = 0 }},
		{"overflowing accept time", func(o *AuthenticatorOptions) { o.AcceptTime = time.Duration(1) << 62 }},
		{"zero auth timeout", func(o *AuthenticatorOptions) { o.AuthTimeout = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := base
			tc.mutate(&options)
			if _, err := NewAuthenticator(options); err == nil {
				t.Fatal("expected constructor error")
			}
		})
	}

	authenticator, err := NewAuthenticator(base)
	if err != nil {
		t.Fatalf("NewAuthenticator returned error: %v", err)
	}
	if authenticator.logger == nil || authenticator.now == nil {
		t.Fatal("expected default logger and clock")
	}
	if len(authenticator.dummySecret) != spec.New().Size() {
		t.Fatalf("dummy secret length = %d, want %d",
			len(authenticator.dummySecret), spec.New().Size())
	}
}

// TestHandshakeIdentityConnectionErrors 检查连接为空与期限设置失败的路径。
func TestHandshakeIdentityConnectionErrors(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	registry := mustRegistry(t, spec, []auth.User{{Name: "alice", Secret: "alice-secret"}})
	now := time.Unix(1700000000, 0)
	authenticator := newTestAuthenticator(t, spec, registry, now, time.Second)
	frame := makeFrame(spec, identity, testSalt(11), unixSeconds(now))

	if _, _, err := authenticator.HandshakeIdentity(context.Background(), nil); err == nil {
		t.Fatal("expected nil connection error")
	}

	t.Run("set read deadline", func(t *testing.T) {
		conn := &fakeConn{
			remote:      testAddr("192.0.2.10:1234"),
			setReadErrs: []error{errors.New("set failed")},
		}
		_, _, err := authenticator.HandshakeIdentity(context.Background(), conn)
		if err == nil || !strings.Contains(err.Error(), "set ASP auth deadline") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("clear read deadline", func(t *testing.T) {
		conn := &fakeConn{
			remote:      testAddr("192.0.2.10:1234"),
			readBuf:     *bytes.NewBuffer(frame[:]),
			setReadErrs: []error{nil, errors.New("clear failed")},
		}
		_, _, err := authenticator.HandshakeIdentity(context.Background(), conn)
		if err == nil || !strings.Contains(err.Error(), "clear ASP auth deadline") {
			t.Fatalf("error = %v", err)
		}
	})
}

// TestTimestampWithinNegativeNow 检查负数当前时间被视为无效。
func TestTimestampWithinNegativeNow(t *testing.T) {
	if timestampWithin(0, time.Unix(-1, 0), time.Minute) {
		t.Fatal("negative current time should not be accepted")
	}
}

// TestRemoteIPEdgeCases 检查空地址与非法主机名。
func TestRemoteIPEdgeCases(t *testing.T) {
	cases := []struct {
		name string
		addr net.Addr
		want string
	}{
		{"nil", nil, ""},
		{"missing port", testAddr("no-port"), "no-port"},
		{"invalid host", testAddr("bad host:1234"), "bad host"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := remoteIP(tc.addr); got != tc.want {
				t.Fatalf("remoteIP = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestNewDialerValidation 检查拨号器构造参数校验与默认值。
func TestNewDialerValidation(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	base := DialerOptions{
		Hash:        spec,
		Identity:    identity,
		AuthTimeout: time.Second,
	}

	cases := []struct {
		name   string
		mutate func(*DialerOptions)
	}{
		{"invalid hash", func(o *DialerOptions) { o.Hash = HashSpec{} }},
		{"empty name", func(o *DialerOptions) { o.Identity = Identity{Secret: []byte("x")} }},
		{"empty secret", func(o *DialerOptions) { o.Identity = Identity{Name: "alice"} }},
		{"zero timeout", func(o *DialerOptions) { o.AuthTimeout = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := base
			tc.mutate(&options)
			if _, err := NewDialer(options); err == nil {
				t.Fatal("expected constructor error")
			}
		})
	}

	dialer, err := NewDialer(base)
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}
	if dialer.baseDialer == nil || dialer.now == nil || dialer.random == nil {
		t.Fatal("expected default dialer, clock and random source")
	}
}

// TestNewIdentityRejectsInvalidHashSpec 检查非法哈希配置。
func TestNewIdentityRejectsInvalidHashSpec(t *testing.T) {
	if _, err := NewIdentity(HashSpec{}, auth.User{Name: "alice", Secret: "alice-secret"}); err == nil {
		t.Fatal("expected invalid hash spec error")
	}
}

// TestNewRegistryPropagatesIdentityError 检查内部身份构造失败会向上返回。
func TestNewRegistryPropagatesIdentityError(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	if _, err := NewRegistry(spec, []auth.User{{Name: "", Secret: "alice-secret"}}); err == nil {
		t.Fatal("expected identity error")
	}
}

// TestDialerAuthenticateRandomError 检查随机源失败。
func TestDialerAuthenticateRandomError(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	dialer := &Dialer{
		hash:        spec,
		identity:    identity,
		authTimeout: time.Second,
		now:         time.Now,
		random:      errorReader{err: errors.New("no entropy")},
	}
	if err := dialer.authenticate(context.Background(), &fakeConn{}); err == nil {
		t.Fatal("expected random source error")
	}
}

// TestDialerAuthenticatePreEpoch 检查系统时间早于 Unix epoch。
func TestDialerAuthenticatePreEpoch(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	dialer := &Dialer{
		hash:        spec,
		identity:    identity,
		authTimeout: time.Second,
		now:         func() time.Time { return time.Unix(-1, 0) },
		random:      bytes.NewReader(make([]byte, SaltSize)),
	}
	if err := dialer.authenticate(context.Background(), &fakeConn{}); err == nil {
		t.Fatal("expected pre-epoch error")
	}
}

// TestDialerAuthenticateDeadlineAndWriteErrors 检查写期限与写入失败路径。
func TestDialerAuthenticateDeadlineAndWriteErrors(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	newDialer := func() *Dialer {
		return &Dialer{
			hash:        spec,
			identity:    identity,
			authTimeout: time.Second,
			now:         time.Now,
			random:      bytes.NewReader(make([]byte, SaltSize)),
		}
	}

	t.Run("set write deadline", func(t *testing.T) {
		conn := &fakeConn{setWriteErrs: []error{errors.New("set failed")}}
		err := newDialer().authenticate(context.Background(), conn)
		if err == nil || !strings.Contains(err.Error(), "set ASP auth deadline") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("write failure", func(t *testing.T) {
		conn := &fakeConn{writeErr: errors.New("write failed")}
		err := newDialer().authenticate(context.Background(), conn)
		if err == nil || !strings.Contains(err.Error(), "write ASP auth frame") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("context canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		conn := &fakeConn{writeErr: errors.New("write failed")}
		err := newDialer().authenticate(ctx, conn)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
	})

	t.Run("clear write deadline", func(t *testing.T) {
		conn := &fakeConn{setWriteErrs: []error{nil, errors.New("clear failed")}}
		err := newDialer().authenticate(context.Background(), conn)
		if err == nil || !strings.Contains(err.Error(), "clear ASP auth deadline") {
			t.Fatalf("error = %v", err)
		}
	})
}

// TestDialerAuthenticateCancelClosesConnection 检查取消上下文会关闭连接。
func TestDialerAuthenticateCancelClosesConnection(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	dialer := &Dialer{
		hash:        spec,
		identity:    identity,
		authTimeout: time.Second,
		now:         time.Now,
		random:      bytes.NewReader(make([]byte, SaltSize)),
	}

	ctx, cancel := context.WithCancel(context.Background())
	conn := &blockingWriteConn{
		started: make(chan struct{}),
		unblock: make(chan struct{}),
	}
	done := make(chan error, 1)
	go func() {
		done <- dialer.authenticate(ctx, conn)
	}()

	select {
	case <-conn.started:
	case <-time.After(2 * time.Second):
		t.Fatal("write did not start in time")
	}
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("authenticate did not return in time")
	}
}

// TestDialContextDialError 检查拨号失败。
func TestDialContextDialError(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	dialer, err := NewDialer(DialerOptions{
		BaseDialer:  &net.Dialer{Timeout: time.Second},
		Hash:        spec,
		Identity:    identity,
		AuthTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}
	if _, err := dialer.DialContext(context.Background(), "tcp", "bad-address"); err == nil {
		t.Fatal("expected dial error")
	}
}

// TestDialContextAuthenticateFailure 检查认证失败会关闭连接。
func TestDialContextAuthenticateFailure(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	dialer, err := NewDialer(DialerOptions{
		BaseDialer:  &net.Dialer{Timeout: time.Second},
		Hash:        spec,
		Identity:    identity,
		AuthTimeout: time.Second,
		Random:      errorReader{err: errors.New("no entropy")},
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}
	if _, err := dialer.DialContext(context.Background(), "tcp", listener.Addr().String()); err == nil {
		t.Fatal("expected authentication error")
	}
}
