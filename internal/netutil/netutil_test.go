package netutil

import (
	"errors"
	"io"
	"net"
	"testing"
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

// TestRemoteIP 检查空地址、非法主机名与 IPv4-mapped IPv6 归一化。
func TestRemoteIP(t *testing.T) {
	cases := []struct {
		name string
		addr net.Addr
		want string
	}{
		{"nil", nil, ""},
		{"missing port", testAddr("no-port"), "no-port"},
		{"invalid host", testAddr("bad host:1234"), "bad host"},
		{"ipv4", testAddr("192.0.2.1:1234"), "192.0.2.1"},
		{"ipv6", testAddr("[2001:db8::1]:1234"), "2001:db8::1"},
		{"mapped", testAddr("[::ffff:192.0.2.1]:1234"), "192.0.2.1"},
		{"zone", testAddr("[fe80::1%eth0]:1234"), "fe80::1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RemoteIP(tc.addr); got != tc.want {
				t.Fatalf("RemoteIP = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestIsTimeout 检查超时错误识别。
func TestIsTimeout(t *testing.T) {
	if IsTimeout(nil) {
		t.Fatal("nil must not be timeout")
	}
	if IsTimeout(errors.New("plain")) {
		t.Fatal("plain error must not be timeout")
	}
	if !IsTimeout(timeoutError{}) {
		t.Fatal("timeout error should be recognized")
	}
}

// partialWriter 先写入部分数据再成功或失败。
type partialWriter struct {
	chunks [][]byte
	err    error
}

// Write 模拟部分写入。
func (w *partialWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if len(w.chunks) == 0 {
		return len(p), nil
	}
	chunk := w.chunks[0]
	w.chunks = w.chunks[1:]
	n := copy(p, chunk)
	return n, nil
}

// TestWriteFull 检查完整写入、部分写入与错误路径。
func TestWriteFull(t *testing.T) {
	if err := WriteFull(io.Discard, nil); err != nil {
		t.Fatalf("WriteFull(nil) returned error: %v", err)
	}
	if err := WriteFull(io.Discard, []byte("abc")); err != nil {
		t.Fatalf("WriteFull returned error: %v", err)
	}

	writer := &partialWriter{chunks: [][]byte{[]byte("ab"), []byte("cd"), []byte("ef")}}
	if err := WriteFull(writer, []byte("abcdef")); err != nil {
		t.Fatalf("partial WriteFull returned error: %v", err)
	}
	if len(writer.chunks) != 0 {
		t.Fatalf("remaining chunks = %d", len(writer.chunks))
	}

	writeErr := errors.New("write failed")
	if err := WriteFull(&partialWriter{err: writeErr}, []byte("x")); !errors.Is(err, writeErr) {
		t.Fatalf("WriteFull error = %v, want %v", err, writeErr)
	}
}
