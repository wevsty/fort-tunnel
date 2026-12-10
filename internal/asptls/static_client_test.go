package asptls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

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

// TestStaticClientVerifiesCA 检查使用 CA 文件验证服务端证书。
func TestStaticClientVerifiesCA(t *testing.T) {
	certFile, keyFile, _ := writeTestCertificate(t)
	address := startStaticTLSBackend(t, certFile, keyFile)

	client, err := NewStaticClient(StaticClientOptions{
		BaseDialer:  &net.Dialer{Timeout: 2 * time.Second},
		CAFile:      certFile,
		ServerName:  "transparent.test",
		AuthTimeout: 2 * time.Second,
		Logger:      discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	echoThroughClient(t, client, address)
}

// TestStaticClientHashPin 检查跳过系统验证后使用证书指纹。
func TestStaticClientHashPin(t *testing.T) {
	certFile, keyFile, _ := writeTestCertificate(t)
	address := startStaticTLSBackend(t, certFile, keyFile)
	hash := testCertificateHash(t, certFile)

	client, err := NewStaticClient(StaticClientOptions{
		BaseDialer:  &net.Dialer{Timeout: 2 * time.Second},
		CertHash:    hash,
		AuthTimeout: 2 * time.Second,
		Logger:      discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	echoThroughClient(t, client, address)
}

// TestStaticClientRejectsWrongHash 检查指纹不匹配时握手失败。
func TestStaticClientRejectsWrongHash(t *testing.T) {
	certFile, keyFile, _ := writeTestCertificate(t)
	address := startStaticTLSBackend(t, certFile, keyFile)

	client, err := NewStaticClient(StaticClientOptions{
		BaseDialer:         &net.Dialer{Timeout: 2 * time.Second},
		InsecureSkipVerify: true,
		CertHash:           strings.Repeat("00", sha256.Size),
		AuthTimeout:        2 * time.Second,
		Logger:             discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if _, err := client.DialContext(context.Background(), "tcp", address); err == nil {
		t.Fatal("expected certificate hash mismatch")
	}
}

// TestStaticClientRejectsSelfSignedWithoutCA 检查未配置信任或指纹时拒绝自签证书。
func TestStaticClientRejectsSelfSignedWithoutCA(t *testing.T) {
	certFile, keyFile, _ := writeTestCertificate(t)
	address := startStaticTLSBackend(t, certFile, keyFile)

	client, err := NewStaticClient(StaticClientOptions{
		BaseDialer:  &net.Dialer{Timeout: 2 * time.Second},
		AuthTimeout: 2 * time.Second,
		Logger:      discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if _, err := client.DialContext(context.Background(), "tcp", address); err == nil {
		t.Fatal("expected self-signed certificate rejection")
	}
}

// TestStaticClientSkipHostnameVerification 检查跳主机名校验时仍校验证书链。
func TestStaticClientSkipHostnameVerification(t *testing.T) {
	certFile, keyFile, _ := writeTestCertificate(t)
	address := startStaticTLSBackend(t, certFile, keyFile)

	strict, err := NewStaticClient(StaticClientOptions{
		BaseDialer:  &net.Dialer{Timeout: 2 * time.Second},
		CAFile:      certFile,
		ServerName:  "wrong.test",
		AuthTimeout: 2 * time.Second,
		Logger:      discardLogger(),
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
		BaseDialer:           &net.Dialer{Timeout: 2 * time.Second},
		CAFile:               certFile,
		ServerName:           "wrong.test",
		SkipServerNameVerify: true,
		AuthTimeout:          2 * time.Second,
		Logger:               logger,
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	echoThroughClient(t, relaxed, address)
	if !strings.Contains(output.String(), "TLS hostname verification disabled") {
		t.Fatalf("missing warning: %s", output.String())
	}

	// 换一张不受信任的证书作为信任锚，链校验仍然必须失败。
	otherCert, _, _ := writeTestCertificate(t)
	untrusted, err := NewStaticClient(StaticClientOptions{
		BaseDialer:           &net.Dialer{Timeout: 2 * time.Second},
		CAFile:               otherCert,
		ServerName:           "wrong.test",
		SkipServerNameVerify: true,
		AuthTimeout:          2 * time.Second,
		Logger:               discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if _, err := untrusted.DialContext(context.Background(), "tcp", address); err == nil {
		t.Fatal("expected certificate chain verification failure")
	}
}

// TestStaticClientInvalidOptions 检查非法 CA 与指纹配置。
func TestStaticClientInvalidOptions(t *testing.T) {
	if _, err := NewStaticClient(StaticClientOptions{
		AuthTimeout: time.Second,
		CAFile:      "missing-ca.pem",
	}); err == nil {
		t.Fatal("expected missing CA file error")
	}

	certFile, _, _ := writeTestCertificate(t)
	invalidPEM := certFile + ".invalid"
	if err := os.WriteFile(invalidPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStaticClient(StaticClientOptions{
		AuthTimeout: time.Second,
		CAFile:      invalidPEM,
	}); err == nil {
		t.Fatal("expected invalid CA file error")
	}

	for _, hash := range []string{"not-hex", strings.Repeat("aa", 16)} {
		if _, err := NewStaticClient(StaticClientOptions{
			AuthTimeout: time.Second,
			CertHash:    hash,
		}); err == nil {
			t.Fatalf("expected invalid hash error for %q", hash)
		}
	}

	if _, err := NewStaticClient(StaticClientOptions{
		AuthTimeout:          time.Second,
		SkipServerNameVerify: true,
	}); err == nil {
		t.Fatal("expected skip server name verification without trust anchor error")
	}
	if _, err := NewStaticClient(StaticClientOptions{
		AuthTimeout:          time.Second,
		CAFile:               certFile,
		SkipServerNameVerify: true,
		InsecureSkipVerify:   true,
	}); err == nil {
		t.Fatal("expected conflicting verification options error")
	}
}

// TestStaticClientInsecureWarning 检查关闭证书验证时输出警告。
func TestStaticClientInsecureWarning(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if _, err := NewStaticClient(StaticClientOptions{
		AuthTimeout:        time.Second,
		InsecureSkipVerify: true,
		Logger:             logger,
	}); err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}
	if !strings.Contains(output.String(), "TLS certificate verification disabled") {
		t.Fatalf("missing warning: %s", output.String())
	}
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

// TestStaticClientSetDeadlineError 检查握手期限设置失败。
func TestStaticClientSetDeadlineError(t *testing.T) {
	client, err := NewStaticClient(StaticClientOptions{
		BaseDialer:  fakeDialer{conn: &fakeConn{setDeadlineErr: errors.New("set failed")}},
		ServerName:  "transparent.test",
		AuthTimeout: time.Second,
		Logger:      discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}

	if _, err := client.DialContext(context.Background(), "tcp", "127.0.0.1:1"); err == nil ||
		!strings.Contains(err.Error(), "set TLS handshake deadline") {
		t.Fatalf("error = %v", err)
	}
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
		InsecureSkipVerify: true,
		AuthTimeout:        2 * time.Second,
		Logger:             discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}

	if _, err := client.DialContext(context.Background(), "tcp", address); err == nil ||
		!strings.Contains(err.Error(), "clear TLS handshake deadline") {
		t.Fatalf("error = %v", err)
	}
}

// TestStaticClientAddressWithoutPort 检查地址缺少端口时回退为整串主机名。
func TestStaticClientAddressWithoutPort(t *testing.T) {
	client, err := NewStaticClient(StaticClientOptions{
		BaseDialer:  fakeDialer{conn: &fakeConn{}},
		AuthTimeout: 100 * time.Millisecond,
		Logger:      discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticClient returned error: %v", err)
	}

	if _, err := client.DialContext(context.Background(), "tcp", "transparent.test"); err == nil {
		t.Fatal("expected handshake error")
	}
}
