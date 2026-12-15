package tlsupgrade

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/identity"
)

// testSpec 创建测试用哈希算法。
func testSpec(t *testing.T) hashspec.Spec {
	t.Helper()
	spec, err := hashspec.New("sha3-256")
	if err != nil {
		t.Fatalf("hashspec.New returned error: %v", err)
	}
	return spec
}

// testIdentity 创建测试用用户身份。
func testIdentity(t *testing.T, spec hashspec.Spec) identity.Identity {
	t.Helper()
	user, err := identity.New(spec, authUser("alice", "alice-secret"))
	if err != nil {
		t.Fatalf("identity.New returned error: %v", err)
	}
	return user
}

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

// funcAuthenticator 是测试用身份认证函数。
type funcAuthenticator func(context.Context, net.Conn) (net.Conn, identity.Identity, error)

// HandshakeIdentity 实现 IdentityAuthenticator。
func (f funcAuthenticator) HandshakeIdentity(ctx context.Context, conn net.Conn) (net.Conn, identity.Identity, error) {
	return f(ctx, conn)
}

// fakeDialer 固定返回连接或错误。
type fakeDialer struct {
	conn net.Conn
	err  error
}

// DialContext 返回预设连接或错误。
func (d fakeDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.conn, d.err
}

// fakeConn 是支持注入期限、读、写错误的 net.Conn。
type fakeConn struct {
	remote         net.Addr
	readBuf        []byte
	readErr        error
	writeErr       error
	setDeadlineErr error
}

// Read 从缓冲区读取，读完后返回 readErr 或 EOF。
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

// Write 返回预设错误或接受全部字节。
func (c *fakeConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(p), nil
}

// Close 不执行任何操作。
func (c *fakeConn) Close() error { return nil }

// LocalAddr 返回空地址。
func (c *fakeConn) LocalAddr() net.Addr { return nil }

// RemoteAddr 返回测试指定的对端地址。
func (c *fakeConn) RemoteAddr() net.Addr { return c.remote }

// SetDeadline 返回预设错误。
func (c *fakeConn) SetDeadline(time.Time) error { return c.setDeadlineErr }

// SetReadDeadline 始终成功。
func (c *fakeConn) SetReadDeadline(time.Time) error { return nil }

// SetWriteDeadline 始终成功。
func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }

// deadlineErrorConn 在第 failAt 次 SetDeadline 时返回错误。
type deadlineErrorConn struct {
	net.Conn
	mu     sync.Mutex
	calls  int
	failAt int
}

// SetDeadline 按调用次数注入错误。
func (c *deadlineErrorConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.calls++
	call := c.calls
	c.mu.Unlock()
	if call == c.failAt {
		return errors.New("deadline failure")
	}
	return c.Conn.SetDeadline(t)
}
