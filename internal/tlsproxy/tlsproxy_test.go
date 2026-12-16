package tlsproxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// writeTestCertificate 生成透明 TLS 测试用自签证书。
func writeTestCertificate(t *testing.T) (string, string, *x509.CertPool) {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate private key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "transparent.test"},
		DNSNames:              []string{"transparent.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}

	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write certificate: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write private key: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return certFile, keyFile, pool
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
func (timeoutError) Error() string { return "i/o timeout" }

// Timeout 报告超时。
func (timeoutError) Timeout() bool { return true }

// Temporary 报告可重试。
func (timeoutError) Temporary() bool { return true }

// fakeDialer 固定返回连接或错误。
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
	closed         bool
}

// Read 始终返回 EOF。
func (c *fakeConn) Read([]byte) (int, error) { return 0, io.EOF }

// Write 接受全部字节。
func (c *fakeConn) Write(p []byte) (int, error) { return len(p), nil }

// Close 标记关闭。
func (c *fakeConn) Close() error {
	c.closed = true
	return nil
}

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

// TestStaticServerTransparentTLS 检查透明 TLS 终止后可以读写明文。
func TestStaticServerTransparentTLS(t *testing.T) {
	certFile, keyFile, pool := writeTestCertificate(t)
	server, err := NewStaticServer(StaticServerOptions{
		CertFile:              certFile,
		KeyFile:               keyFile,
		HandshakeTotalTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewStaticServer returned error: %v", err)
	}
	if server.logger == nil {
		t.Fatal("expected default logger")
	}
	if server.config.MinVersion != tls.VersionTLS13 {
		t.Fatalf("static TLS min version = %x, want TLS 1.3", server.config.MinVersion)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	serverResult := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		defer conn.Close()
		upgraded, err := server.Handshake(context.Background(), conn)
		if err != nil {
			serverResult <- err
			return
		}
		payload := make([]byte, len("hello"))
		if _, err := io.ReadFull(upgraded, payload); err != nil {
			serverResult <- err
			return
		}
		if string(payload) != "hello" {
			serverResult <- errors.New("unexpected payload")
			return
		}
		if _, err := upgraded.Write([]byte("world")); err != nil {
			serverResult <- err
			return
		}
		serverResult <- nil
	}()

	clientConfig := &tls.Config{
		RootCAs:    pool,
		ServerName: "transparent.test",
		MinVersion: tls.VersionTLS12,
	}
	conn, err := tls.Dial("tcp", listener.Addr().String(), clientConfig)
	if err != nil {
		t.Fatalf("TLS dial: %v", err)
	}
	defer conn.Close()
	if state := conn.ConnectionState(); state.Version != tls.VersionTLS13 {
		t.Fatalf("TLS version = %x, want TLS 1.3", state.Version)
	}

	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	response := make([]byte, len("world"))
	if _, err := io.ReadFull(conn, response); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(response) != "world" {
		t.Fatalf("response = %q", response)
	}

	if err := <-serverResult; err != nil {
		t.Fatalf("server error: %v", err)
	}
}

// TestStaticServerValidationAndFailures 检查服务端构造校验、空连接与握手失败。
func TestStaticServerValidationAndFailures(t *testing.T) {
	if _, err := NewStaticServer(StaticServerOptions{HandshakeTotalTimeout: time.Second}); err == nil {
		t.Fatal("expected empty certificate path error")
	}
	if _, err := NewStaticServer(StaticServerOptions{
		CertFile: "missing-cert.pem", KeyFile: "missing-key.pem", HandshakeTotalTimeout: time.Second,
	}); err == nil {
		t.Fatal("expected missing certificate error")
	}
	certFile, keyFile, _ := writeTestCertificate(t)
	if _, err := NewStaticServer(StaticServerOptions{
		CertFile: certFile, KeyFile: keyFile, HandshakeTotalTimeout: 0,
	}); err == nil {
		t.Fatal("expected handshake total timeout error")
	}

	server, err := NewStaticServer(StaticServerOptions{
		CertFile: certFile, KeyFile: keyFile, HandshakeTotalTimeout: time.Second, Logger: discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticServer returned error: %v", err)
	}
	if _, err := server.Handshake(context.Background(), nil); err == nil {
		t.Fatal("expected nil connection error")
	}
	if _, err := server.Handshake(context.Background(), &fakeConn{setDeadlineErr: errors.New("set failed")}); err == nil {
		t.Fatal("expected deadline error")
	}
}

// TestStaticServerRejectsTLS12 检查透明 TLS 代理拒绝 TLS 1.2。
func TestStaticServerRejectsTLS12(t *testing.T) {
	certFile, keyFile, pool := writeTestCertificate(t)
	server, err := NewStaticServer(StaticServerOptions{
		CertFile: certFile, KeyFile: keyFile, HandshakeTotalTimeout: 2 * time.Second, Logger: discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticServer returned error: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	serverResult := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		defer conn.Close()
		_, err = server.Handshake(context.Background(), conn)
		serverResult <- err
	}()

	clientConfig := &tls.Config{
		RootCAs:    pool,
		ServerName: "transparent.test",
		MinVersion: tls.VersionTLS12,
		// #nosec G402 -- 测试显式使用 TLS 1.2 验证服务端拒绝旧版本。
		MaxVersion: tls.VersionTLS12,
	}
	conn, err := tls.Dial("tcp", listener.Addr().String(), clientConfig)
	if err == nil {
		_ = conn.Close()
		t.Fatal("expected TLS 1.2 handshake to be rejected")
	}
	if err := <-serverResult; err == nil {
		t.Fatal("expected server handshake error")
	}
}

// TestStaticServerTLSFailureLog 检查透明 TLS 握手失败日志字段。
func TestStaticServerTLSFailureLog(t *testing.T) {
	certFile, keyFile, _ := writeTestCertificate(t)
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	server, err := NewStaticServer(StaticServerOptions{
		CertFile: certFile, KeyFile: keyFile, HandshakeTotalTimeout: time.Second, Logger: logger,
	})
	if err != nil {
		t.Fatalf("NewStaticServer returned error: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	serverResult := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverResult <- err
			return
		}
		defer conn.Close()
		_, err = server.Handshake(context.Background(), conn)
		serverResult <- err
	}()

	conn, err := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_, _ = conn.Write([]byte("not a TLS client hello"))
	_ = conn.Close()

	if err := <-serverResult; err == nil {
		t.Fatal("expected TLS handshake failure")
	}
	record := decodeLastLogRecord(t, output.String())
	if record["msg"] != "tls handshake failure" || record["event"] != "tls_handshake_failure" ||
		record["protocol"] != "tls" || record["remote_ip"] != "127.0.0.1" {
		t.Fatalf("unexpected log record: %#v", record)
	}
}

// TestLogTLSHandshakeFailureTimeout 检查超时原因字段。
func TestLogTLSHandshakeFailureTimeout(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	logTLSHandshakeFailure(context.Background(), logger, "tls",
		&fakeConn{remote: testAddr("192.0.2.10:1234")}, timeoutError{})
	record := decodeLastLogRecord(t, output.String())
	if record["reason"] != reasonHandshakeTimeout {
		t.Fatalf("reason = %v", record["reason"])
	}
}

// TestStaticServerClearDeadlineError 检查透明 TLS 服务端清除期限失败。
func TestStaticServerClearDeadlineError(t *testing.T) {
	certFile, keyFile, _ := writeTestCertificate(t)
	server, err := NewStaticServer(StaticServerOptions{
		CertFile: certFile, KeyFile: keyFile, HandshakeTotalTimeout: 2 * time.Second, Logger: discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticServer returned error: %v", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	result := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer conn.Close()
		wrapped := &deadlineErrorConn{Conn: conn, failAt: 2}
		_, err = server.Handshake(context.Background(), wrapped)
		result <- err
	}()

	client, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13,
		// #nosec G402 -- 测试客户端连接自签证书服务端，跳过证书校验。
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("tls.Dial returned error: %v", err)
	}
	defer client.Close()

	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "clear TLS handshake deadline") {
			t.Fatalf("error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server handshake did not return in time")
	}
}

// startStaticTLSBackend 启动一个使用指定证书的 TLS echo 服务。
func startStaticTLSBackend(t *testing.T, certFile, keyFile string) string {
	t.Helper()

	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("load certificate: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen TLS backend: %v", err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
	})

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tlsConn := tls.Server(conn, &tls.Config{
					MinVersion:   tls.VersionTLS13,
					Certificates: []tls.Certificate{certificate},
				})
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				_, _ = io.Copy(tlsConn, tlsConn)
			}(conn)
		}
	}()
	return listener.Addr().String()
}

// testCertificateHash 返回证书文件的 SHA-256 指纹。
func testCertificateHash(t *testing.T, certFile string) string {
	t.Helper()
	// #nosec G304 -- 证书路径来自测试临时目录。
	data, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatalf("read certificate: %v", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("decode certificate PEM")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	sum := sha256.Sum256(certificate.Raw)
	return hex.EncodeToString(sum[:])
}

// echoThroughClient 通过客户端连接发送并校验回显。
func echoThroughClient(t *testing.T, client *StaticClient, address string) {
	t.Helper()
	conn, err := client.DialContext(context.Background(), "tcp", address)
	if err != nil {
		t.Fatalf("DialContext returned error: %v", err)
	}
	defer conn.Close()
	if state := conn.(*tls.Conn).ConnectionState(); state.Version != tls.VersionTLS13 {
		t.Fatalf("TLS version = %x", state.Version)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	message := []byte("hello static tls")
	if _, err := conn.Write(message); err != nil {
		t.Fatalf("write: %v", err)
	}
	echo := make([]byte, len(message))
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(echo, message) {
		t.Fatalf("echo = %q", echo)
	}
}

// TestStaticClientVerifiesCAAndHashPin 检查 CA 校验、指纹固定与错误处理。
func TestStaticClientVerifiesCAAndHashPin(t *testing.T) {
	certFile, keyFile, _ := writeTestCertificate(t)
	address := startStaticTLSBackend(t, certFile, keyFile)

	client, err := NewStaticClient(StaticClientOptions{
		BaseDialer:            &net.Dialer{Timeout: 2 * time.Second},
		CAFile:                certFile,
		ServerName:            "transparent.test",
		HandshakeTotalTimeout: 2 * time.Second,
		Logger:                discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	echoThroughClient(t, client, address)

	hash := testCertificateHash(t, certFile)
	pinned, err := NewStaticClient(StaticClientOptions{
		BaseDialer:            &net.Dialer{Timeout: 2 * time.Second},
		CertHash:              hash,
		HandshakeTotalTimeout: 2 * time.Second,
		Logger:                discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	echoThroughClient(t, pinned, address)

	wrong, err := NewStaticClient(StaticClientOptions{
		BaseDialer:            &net.Dialer{Timeout: 2 * time.Second},
		InsecureSkipVerify:    true,
		CertHash:              strings.Repeat("00", sha256.Size),
		HandshakeTotalTimeout: 2 * time.Second,
		Logger:                discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if _, err := wrong.DialContext(context.Background(), "tcp", address); err == nil {
		t.Fatal("expected certificate hash mismatch")
	}

	untrusted, err := NewStaticClient(StaticClientOptions{
		BaseDialer:            &net.Dialer{Timeout: 2 * time.Second},
		HandshakeTotalTimeout: 2 * time.Second,
		Logger:                discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if _, err := untrusted.DialContext(context.Background(), "tcp", address); err == nil {
		t.Fatal("expected self-signed certificate rejection")
	}
}

// TestStaticClientSkipHostnameVerification 检查跳主机名校验时仍校验证书链。
func TestStaticClientSkipHostnameVerification(t *testing.T) {
	certFile, keyFile, _ := writeTestCertificate(t)
	address := startStaticTLSBackend(t, certFile, keyFile)

	strict, err := NewStaticClient(StaticClientOptions{
		BaseDialer:            &net.Dialer{Timeout: 2 * time.Second},
		CAFile:                certFile,
		ServerName:            "wrong.test",
		HandshakeTotalTimeout: 2 * time.Second,
		Logger:                discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if _, err := strict.DialContext(context.Background(), "tcp", address); err == nil {
		t.Fatal("expected hostname verification failure")
	}

	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	relaxed, err := NewStaticClient(StaticClientOptions{
		BaseDialer:            &net.Dialer{Timeout: 2 * time.Second},
		CAFile:                certFile,
		ServerName:            "wrong.test",
		SkipServerNameVerify:  true,
		HandshakeTotalTimeout: 2 * time.Second,
		Logger:                logger,
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	echoThroughClient(t, relaxed, address)
	if !strings.Contains(output.String(), "TLS hostname verification disabled") {
		t.Fatalf("missing warning: %s", output.String())
	}

	otherCert, _, _ := writeTestCertificate(t)
	untrusted, err := NewStaticClient(StaticClientOptions{
		BaseDialer:            &net.Dialer{Timeout: 2 * time.Second},
		CAFile:                otherCert,
		ServerName:            "wrong.test",
		SkipServerNameVerify:  true,
		HandshakeTotalTimeout: 2 * time.Second,
		Logger:                discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if _, err := untrusted.DialContext(context.Background(), "tcp", address); err == nil {
		t.Fatal("expected certificate chain verification failure")
	}

	// 不配置 ServerName 时告警字段只包含 ca_file。
	noName, err := NewStaticClient(StaticClientOptions{
		BaseDialer:            &net.Dialer{Timeout: 2 * time.Second},
		CAFile:                certFile,
		SkipServerNameVerify:  true,
		HandshakeTotalTimeout: time.Second,
		Logger:                discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if noName.config.ServerName != "" {
		t.Fatal("expected empty server name")
	}
}

// TestStaticClientInvalidOptions 检查非法 CA、指纹与组合校验。
func TestStaticClientInvalidOptions(t *testing.T) {
	if _, err := NewStaticClient(StaticClientOptions{HandshakeTotalTimeout: 0}); err == nil {
		t.Fatal("expected handshake total timeout error")
	}
	if _, err := NewStaticClient(StaticClientOptions{
		HandshakeTotalTimeout: time.Second, CAFile: "missing-ca.pem",
	}); err == nil {
		t.Fatal("expected missing CA file error")
	}

	certFile, _, _ := writeTestCertificate(t)
	invalidPEM := certFile + ".invalid"
	if err := os.WriteFile(invalidPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStaticClient(StaticClientOptions{
		HandshakeTotalTimeout: time.Second, CAFile: invalidPEM,
	}); err == nil {
		t.Fatal("expected invalid CA file error")
	}

	for _, hash := range []string{"not-hex", strings.Repeat("aa", 16)} {
		if _, err := NewStaticClient(StaticClientOptions{
			HandshakeTotalTimeout: time.Second, CertHash: hash,
		}); err == nil {
			t.Fatalf("expected invalid hash error for %q", hash)
		}
	}

	if _, err := NewStaticClient(StaticClientOptions{
		HandshakeTotalTimeout: time.Second, SkipServerNameVerify: true,
	}); err == nil {
		t.Fatal("expected skip server name verification without trust anchor error")
	}
	if _, err := NewStaticClient(StaticClientOptions{
		HandshakeTotalTimeout: time.Second, CAFile: certFile,
		SkipServerNameVerify: true, InsecureSkipVerify: true,
	}); err == nil {
		t.Fatal("expected conflicting verification options error")
	}
}

// TestStaticClientDefaultAndWarnings 检查默认拨号器、日志器与告警分支。
func TestStaticClientDefaultAndWarnings(t *testing.T) {
	client, err := NewStaticClient(StaticClientOptions{HandshakeTotalTimeout: time.Second})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if client.baseDialer == nil {
		t.Fatal("expected default base dialer")
	}

	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	if _, err := NewStaticClient(StaticClientOptions{
		HandshakeTotalTimeout: time.Second,
		InsecureSkipVerify:    true,
		ServerName:            "example.test",
		Logger:                logger,
	}); err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if !strings.Contains(output.String(), "TLS certificate verification disabled") ||
		!strings.Contains(output.String(), "server_name") {
		t.Fatalf("missing warning: %s", output.String())
	}

	output.Reset()
	certFile, _, _ := writeTestCertificate(t)
	hash := testCertificateHash(t, certFile)
	if _, err := NewStaticClient(StaticClientOptions{
		HandshakeTotalTimeout: time.Second,
		CertHash:              hash,
		Logger:                logger,
	}); err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if !strings.Contains(output.String(), "using certificate hash pin") {
		t.Fatalf("missing pin warning: %s", output.String())
	}
}

// TestStaticClientDialErrors 检查拨号、地址解析与期限错误。
func TestStaticClientDialErrors(t *testing.T) {
	client, err := NewStaticClient(StaticClientOptions{
		BaseDialer:            fakeDialer{err: errors.New("dial failed")},
		HandshakeTotalTimeout: time.Second,
		Logger:                discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if _, err := client.DialContext(context.Background(), "tcp", "server:1"); err == nil {
		t.Fatal("expected dial error")
	}

	t.Run("set deadline error", func(t *testing.T) {
		conn := &fakeConn{setDeadlineErr: errors.New("set failed")}
		client, err := NewStaticClient(StaticClientOptions{
			BaseDialer:            fakeDialer{conn: conn},
			ServerName:            "transparent.test",
			HandshakeTotalTimeout: time.Second,
			Logger:                discardLogger(),
		})
		if err != nil {
			t.Fatalf("NewStaticClient returned error: %v", err)
		}
		if _, err := client.DialContext(context.Background(), "tcp", "127.0.0.1:1"); err == nil ||
			!strings.Contains(err.Error(), "set TLS handshake deadline") {
			t.Fatalf("error = %v", err)
		}
		if !conn.closed {
			t.Fatal("connection should be closed on deadline error")
		}
	})

	t.Run("address parsing branches", func(t *testing.T) {
		for _, addr := range []string{"127.0.0.1:1", "transparent.test"} {
			client, err := NewStaticClient(StaticClientOptions{
				BaseDialer:            fakeDialer{conn: &fakeConn{}},
				HandshakeTotalTimeout: 100 * time.Millisecond,
				Logger:                discardLogger(),
			})
			if err != nil {
				t.Fatalf("NewStaticClient returned error: %v", err)
			}
			if _, err := client.DialContext(context.Background(), "tcp", addr); err == nil {
				t.Fatalf("expected handshake error for %q", addr)
			}
		}
	})
}

// wrapDialer 在真实拨号结果上包装一层连接。
type wrapDialer struct {
	base *net.Dialer
	wrap func(net.Conn) net.Conn
}

// DialContext 拨号并包装连接。
func (d wrapDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.base.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return d.wrap(conn), nil
}

// TestStaticClientClearDeadlineError 检查握手成功后清除期限失败。
func TestStaticClientClearDeadlineError(t *testing.T) {
	certFile, keyFile, _ := writeTestCertificate(t)
	address := startStaticTLSBackend(t, certFile, keyFile)

	client, err := NewStaticClient(StaticClientOptions{
		BaseDialer: wrapDialer{
			base: &net.Dialer{Timeout: 2 * time.Second},
			wrap: func(conn net.Conn) net.Conn {
				return &deadlineErrorConn{Conn: conn, failAt: 2}
			},
		},
		ServerName: "transparent.test",
		// #nosec G402 -- 测试连接自签证书服务端，跳过证书校验。
		InsecureSkipVerify:    true,
		HandshakeTotalTimeout: 2 * time.Second,
		Logger:                discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if _, err := client.DialContext(context.Background(), "tcp", address); err == nil ||
		!strings.Contains(err.Error(), "clear TLS handshake deadline") {
		t.Fatalf("error = %v", err)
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
