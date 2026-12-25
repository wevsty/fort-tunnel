package hasp

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"fort-tunnel/internal/auth"
	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/identity"
)

// testAddr 是测试用的裸 net.Addr。
type testAddr string

// Network 返回固定网络名。
func (a testAddr) Network() string { return "tcp" }

// String 返回测试指定的地址文本。
func (a testAddr) String() string { return string(a) }

// timeoutError 模拟超时错误。
type timeoutError struct{}

// Error 返回错误文本。
func (timeoutError) Error() string { return "timeout" }

// Timeout 报告超时。
func (timeoutError) Timeout() bool { return true }

// Temporary 报告可重试。
func (timeoutError) Temporary() bool { return true }

// errorReader 在读取时固定返回错误。
type errorReader struct {
	err error
}

// Read 返回预设错误。
func (r errorReader) Read([]byte) (int, error) { return 0, r.err }

// fakeConn 是支持注入读、写与期限错误的 net.Conn。
type fakeConn struct {
	remote          net.Addr
	readBuf         []byte
	readErr         error
	writeErrs       []error
	setDeadlineErrs []error
	closed          bool
}

// Read 优先读取缓冲区，其次返回预设错误。
func (c *fakeConn) Read(p []byte) (int, error) {
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	return 0, io.EOF
}

// Write 按预设序列返回错误或接受全部字节。
func (c *fakeConn) Write(p []byte) (int, error) {
	if len(c.writeErrs) > 0 {
		err := c.writeErrs[0]
		c.writeErrs = c.writeErrs[1:]
		if err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// Close 标记关闭。
func (c *fakeConn) Close() error {
	c.closed = true
	return nil
}

// LocalAddr 返回空地址。
func (c *fakeConn) LocalAddr() net.Addr { return nil }

// RemoteAddr 返回测试指定的对端地址。
func (c *fakeConn) RemoteAddr() net.Addr { return c.remote }

// SetDeadline 按预设序列返回错误。
func (c *fakeConn) SetDeadline(time.Time) error {
	if len(c.setDeadlineErrs) > 0 {
		err := c.setDeadlineErrs[0]
		c.setDeadlineErrs = c.setDeadlineErrs[1:]
		return err
	}
	return nil
}

// SetReadDeadline 始终成功。
func (c *fakeConn) SetReadDeadline(time.Time) error { return nil }

// SetWriteDeadline 始终成功。
func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }

// discardLogger 返回丢弃全部输出的日志器。
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// decodeLastLogRecord 解析最后一行 JSON 日志。
func decodeLastLogRecord(t *testing.T, output string) map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) == 0 || lines[len(lines)-1] == "" {
		t.Fatal("no log output")
	}
	var record map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &record); err != nil {
		t.Fatalf("decode log record: %v", err)
	}
	return record
}

// testSpec 创建测试用哈希算法。
func testSpec(t *testing.T) hashspec.Spec {
	t.Helper()
	spec, err := hashspec.New("sha3-256")
	if err != nil {
		t.Fatalf("hashspec.New returned error: %v", err)
	}
	return spec
}

// testUser 创建测试用派生身份。
func testUser(t *testing.T, spec hashspec.Spec, name, secret string) identity.Identity {
	t.Helper()
	user, err := identity.New(spec, auth.User{Name: name, Secret: secret})
	if err != nil {
		t.Fatalf("identity.New returned error: %v", err)
	}
	return user
}

// testRegistry 创建测试用单用户注册表。
func testRegistry(t *testing.T, spec hashspec.Spec, users ...auth.User) *identity.Registry {
	t.Helper()
	if len(users) == 0 {
		users = []auth.User{{Name: "alice", Secret: "alice-secret"}}
	}
	registry, err := identity.NewRegistry(spec, users)
	if err != nil {
		t.Fatalf("identity.NewRegistry returned error: %v", err)
	}
	return registry
}

// fillSalt 生成指定字节填充的测试盐。
func fillSalt(seed byte) (salt [SaltSize]byte) {
	for i := range salt {
		salt[i] = seed
	}
	return salt
}

// validHello 构造指定用户的合法 HANDSHAKE_HELLO。
func validHello(spec hashspec.Spec, user identity.Identity, salt [SaltSize]byte) []byte {
	return assembleHello(salt, user.Name, computeHelloHMAC(spec, user.Secret, salt, user.Name))
}

// validChallenge 构造合法 HANDSHAKE_CHALLENGE。
func validChallenge(
	spec hashspec.Spec,
	user identity.Identity,
	clientSalt [SaltSize]byte,
	serverSalt [SaltSize]byte,
) [ChallengeSize]byte {
	return assembleChallenge(
		serverSalt,
		computeChallengeHMAC(spec, user.Secret, clientSalt, serverSalt, user.Name),
	)
}

// validResponse 构造合法 HANDSHAKE_RESPONSE。
func validResponse(
	spec hashspec.Spec,
	user identity.Identity,
	clientSalt [SaltSize]byte,
	serverSalt [SaltSize]byte,
) [ResponseSize]byte {
	return assembleResponse(
		computeResponseHMAC(spec, user.Secret, clientSalt, serverSalt, user.Name),
	)
}

// failingDirectory 始终返回指定错误的用户目录。
type failingDirectory struct {
	err error
}

// LookupByName 返回预设错误。
func (d failingDirectory) LookupByName(context.Context, string) (identity.Identity, bool, error) {
	return identity.Identity{}, false, d.err
}

// staticDirectory 忽略 context 状态并返回固定用户，用于测试取消后的 I/O 路径。
type staticDirectory struct {
	user identity.Identity
}

// LookupByName 返回固定用户。
func (d staticDirectory) LookupByName(context.Context, string) (identity.Identity, bool, error) {
	return d.user, true, nil
}

// deadlineDirectory 记录查询 context 的期限并返回固定用户。
type deadlineDirectory struct {
	user        identity.Identity
	deadline    time.Time
	hasDeadline bool
}

// LookupByName 记录 context 期限并返回固定用户。
func (d *deadlineDirectory) LookupByName(ctx context.Context, _ string) (identity.Identity, bool, error) {
	d.deadline, d.hasDeadline = ctx.Deadline()
	return d.user, true, nil
}

// newTestAuthenticator 创建测试用服务端认证器。
func newTestAuthenticator(
	t *testing.T,
	spec hashspec.Spec,
	directory UserDirectory,
	logger *slog.Logger,
	random io.Reader,
) *Authenticator {
	t.Helper()
	authenticator, err := NewAuthenticator(AuthenticatorOptions{
		Hash:                  spec,
		Directory:             directory,
		Protocol:              "hasp",
		HandshakeTotalTimeout: time.Minute,
		StepTimeout:           time.Minute,
		Logger:                logger,
		Random:                random,
	})
	if err != nil {
		t.Fatalf("NewAuthenticator returned error: %v", err)
	}
	return authenticator
}

// newTestDialer 创建测试用客户端拨号器。
func newTestDialer(
	t *testing.T,
	spec hashspec.Spec,
	user identity.Identity,
	random io.Reader,
) *Dialer {
	t.Helper()
	dialer, err := NewDialer(DialerOptions{
		Hash:                  spec,
		Identity:              user,
		HandshakeTotalTimeout: time.Minute,
		StepTimeout:           time.Minute,
		Random:                random,
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}
	return dialer
}

// startHASPTestEcho 启动本地回环 echo 后端。
func startHASPTestEcho(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo backend: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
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
