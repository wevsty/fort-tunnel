package asptls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"fort-tunnel/internal/asp"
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
func (timeoutError) Error() string { return "i/o timeout" }

// Timeout 报告为超时。
func (timeoutError) Timeout() bool { return true }

// Temporary 报告为可重试错误。
func (timeoutError) Temporary() bool { return true }

// fakeDialer 固定返回指定连接或错误。
type fakeDialer struct {
	conn net.Conn
	err  error
}

// DialContext 返回预设连接或错误。
func (d fakeDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return d.conn, d.err
}

// fakeConn 是支持注入期限错误的 net.Conn。
type fakeConn struct {
	remote         net.Addr
	setDeadlineErr error
}

// Read 始终返回 EOF。
func (c *fakeConn) Read([]byte) (int, error) { return 0, io.EOF }

// Write 接受全部字节。
func (c *fakeConn) Write(p []byte) (int, error) { return len(p), nil }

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

// TestNewClientValidation 检查客户端构造参数校验。
func TestNewClientValidation(t *testing.T) {
	spec := testSpec(t)
	identity := testIdentity(t, spec, "alice", "alice-secret")

	cases := []struct {
		name    string
		options ClientOptions
	}{
		{"nil base dialer", ClientOptions{Spec: spec, Identity: identity, AuthTimeout: time.Second}},
		{"zero auth timeout", ClientOptions{BaseDialer: fakeDialer{}, Spec: spec, Identity: identity}},
		{"invalid credentials", ClientOptions{BaseDialer: fakeDialer{}, Spec: asp.HashSpec{}, Identity: identity, AuthTimeout: time.Second}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewClient(tc.options); err == nil {
				t.Fatal("expected constructor error")
			}
		})
	}
}

// TestClientDialContextErrors 检查底层拨号与期限设置失败。
func TestClientDialContextErrors(t *testing.T) {
	spec := testSpec(t)
	identity := testIdentity(t, spec, "alice", "alice-secret")

	t.Run("dial error", func(t *testing.T) {
		client, err := NewClient(ClientOptions{
			BaseDialer:  fakeDialer{err: errors.New("dial failed")},
			Spec:        spec,
			Identity:    identity,
			AuthTimeout: time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient returned error: %v", err)
		}
		if _, err := client.DialContext(context.Background(), "tcp", "server:1"); err == nil {
			t.Fatal("expected dial error")
		}
	})

	t.Run("set deadline error", func(t *testing.T) {
		client, err := NewClient(ClientOptions{
			BaseDialer: fakeDialer{conn: &fakeConn{
				setDeadlineErr: errors.New("set failed"),
			}},
			Spec:        spec,
			Identity:    identity,
			AuthTimeout: time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient returned error: %v", err)
		}
		if _, err := client.DialContext(context.Background(), "tcp", "server:1"); err == nil {
			t.Fatal("expected deadline error")
		}
	})
}

// TestLogTLSHandshakeFailureTimeout 检查超时原因字段。
func TestLogTLSHandshakeFailureTimeout(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))

	logTLSHandshakeFailure(context.Background(), logger, "asptls",
		&fakeConn{remote: testAddr("192.0.2.10:1234")}, timeoutError{})

	record := decodeLastLogRecord(t, output.String())
	if record["reason"] != reasonHandshakeTimeout {
		t.Fatalf("reason = %v", record["reason"])
	}
	if record["protocol"] != "asptls" {
		t.Fatalf("protocol = %v", record["protocol"])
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

// TestNewServerValidation 检查服务端构造参数校验与默认日志器。
func TestNewServerValidation(t *testing.T) {
	spec, server := newASPTLSServer(t, discardLogger())
	base := ServerOptions{
		Authenticator: server.authenticator,
		Spec:          spec,
		AuthTimeout:   time.Second,
	}

	cases := []struct {
		name   string
		mutate func(*ServerOptions)
	}{
		{"nil authenticator", func(o *ServerOptions) { o.Authenticator = nil }},
		{"invalid spec", func(o *ServerOptions) { o.Spec = asp.HashSpec{} }},
		{"zero timeout", func(o *ServerOptions) { o.AuthTimeout = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := base
			tc.mutate(&options)
			if _, err := NewServer(options); err == nil {
				t.Fatal("expected constructor error")
			}
		})
	}

	created, err := NewServer(base)
	if err != nil {
		t.Fatalf("NewServer returned error: %v", err)
	}
	if created.logger == nil {
		t.Fatal("expected default logger")
	}
}

// TestServerHandshakeNilConn 检查空连接。
func TestServerHandshakeNilConn(t *testing.T) {
	_, server := newASPTLSServer(t, discardLogger())
	if _, err := server.Handshake(context.Background(), nil); err == nil {
		t.Fatal("expected nil connection error")
	}
}

// TestServerConfigForCacheAndError 检查配置缓存与派生失败。
func TestServerConfigForCacheAndError(t *testing.T) {
	spec, server := newASPTLSServer(t, discardLogger())
	identity := testIdentity(t, spec, "alice", "alice-secret")

	first, err := server.configFor(identity)
	if err != nil {
		t.Fatalf("configFor returned error: %v", err)
	}
	second, err := server.configFor(identity)
	if err != nil {
		t.Fatalf("configFor returned error: %v", err)
	}
	if first != second {
		t.Fatal("expected cached TLS config")
	}

	broken := &Server{
		spec:    asp.HashSpec{},
		logger:  discardLogger(),
		configs: make(map[uint64]*tls.Config),
	}
	if _, err := broken.configFor(identity); err == nil {
		t.Fatal("expected credential derivation error")
	}
}

// TestStaticServerValidation 检查透明 TLS 服务端构造与空连接。
func TestStaticServerValidation(t *testing.T) {
	certFile, keyFile, _ := writeTestCertificate(t)

	if _, err := NewStaticServer(StaticServerOptions{
		CertFile:    certFile,
		KeyFile:     keyFile,
		AuthTimeout: 0,
	}); err == nil {
		t.Fatal("expected auth timeout error")
	}

	server, err := NewStaticServer(StaticServerOptions{
		CertFile:    certFile,
		KeyFile:     keyFile,
		AuthTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("NewStaticServer returned error: %v", err)
	}
	if server.logger == nil {
		t.Fatal("expected default logger")
	}
	if _, err := server.Handshake(context.Background(), nil); err == nil {
		t.Fatal("expected nil connection error")
	}
}

// TestStaticServerSetDeadlineError 检查握手期限设置失败。
func TestStaticServerSetDeadlineError(t *testing.T) {
	certFile, keyFile, _ := writeTestCertificate(t)
	server, err := NewStaticServer(StaticServerOptions{
		CertFile:    certFile,
		KeyFile:     keyFile,
		AuthTimeout: time.Second,
		Logger:      discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticServer returned error: %v", err)
	}

	conn := &fakeConn{setDeadlineErr: errors.New("set failed")}
	if _, err := server.Handshake(context.Background(), conn); err == nil {
		t.Fatal("expected deadline error")
	}
}

// TestStaticClientValidation 检查透明 TLS 客户端构造校验。
func TestStaticClientValidation(t *testing.T) {
	if _, err := NewStaticClient(StaticClientOptions{AuthTimeout: 0}); err == nil {
		t.Fatal("expected auth timeout error")
	}
}

// TestStaticClientInsecureWarningFields 检查关闭 PKI 时记录 server_name。
func TestStaticClientInsecureWarningFields(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))

	if _, err := NewStaticClient(StaticClientOptions{
		AuthTimeout:        time.Second,
		ServerName:         "example.test",
		InsecureSkipVerify: true,
		Logger:             logger,
	}); err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}

	record := decodeLastLogRecord(t, output.String())
	if record["server_name"] != "example.test" {
		t.Fatalf("server_name = %v", record["server_name"])
	}
}

// TestStaticClientDialError 检查拨号失败。
func TestStaticClientDialError(t *testing.T) {
	client, err := NewStaticClient(StaticClientOptions{
		AuthTimeout: time.Second,
		Logger:      discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if _, err := client.DialContext(context.Background(), "tcp", "bad-address"); err == nil {
		t.Fatal("expected dial error")
	}
}

// TestVerifyCertificateFunctions 检查指纹与链校验的空证书和失败路径。
func TestVerifyCertificateFunctions(t *testing.T) {
	hashVerify := verifyCertificateHash(make([]byte, sha256.Size))
	if err := hashVerify(tls.ConnectionState{}); err == nil {
		t.Fatal("expected missing certificate error")
	}

	roots := x509.NewCertPool()
	chainVerify := verifyCertificateChain(roots)
	if err := chainVerify(tls.ConnectionState{}); err == nil {
		t.Fatal("expected missing certificate error")
	}

	certFile, _, _ := writeTestCertificate(t)
	// #nosec G304 -- 证书路径来自测试临时目录。
	data, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read certificate: %v", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("decode certificate PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	if err := chainVerify(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf, leaf}}); err == nil {
		t.Fatal("expected chain verification error")
	}
}
