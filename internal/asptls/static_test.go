package asptls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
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

// TestStaticServerTransparentTLS 检查透明 TLS 终止后可以读写明文。
func TestStaticServerTransparentTLS(t *testing.T) {
	certFile, keyFile, pool := writeTestCertificate(t)
	server, err := NewStaticServer(StaticServerOptions{
		CertFile:    certFile,
		KeyFile:     keyFile,
		AuthTimeout: 2 * time.Second,
		Logger:      discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewStaticServer returned error: %v", err)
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
			serverResult <- errUnexpectedPayload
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

// TestStaticServerRequiresCertificate 检查缺失证书或密钥时拒绝启动。
func TestStaticServerRequiresCertificate(t *testing.T) {
	options := StaticServerOptions{
		CertFile:    "missing-cert.pem",
		KeyFile:     "missing-key.pem",
		AuthTimeout: time.Second,
	}
	if _, err := NewStaticServer(options); err == nil {
		t.Fatal("expected missing certificate error")
	}
	if _, err := NewStaticServer(StaticServerOptions{AuthTimeout: time.Second}); err == nil {
		t.Fatal("expected empty certificate path error")
	}
}

// TestStaticServerRejectsTLS12 检查透明 TLS 代理拒绝 TLS 1.2。
func TestStaticServerRejectsTLS12(t *testing.T) {
	certFile, keyFile, pool := writeTestCertificate(t)
	server, err := NewStaticServer(StaticServerOptions{
		CertFile:    certFile,
		KeyFile:     keyFile,
		AuthTimeout: 2 * time.Second,
		Logger:      discardLogger(),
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
		CertFile:    certFile,
		KeyFile:     keyFile,
		AuthTimeout: time.Second,
		Logger:      logger,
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
	if record["msg"] != "tls handshake failure" {
		t.Fatalf("msg = %v", record["msg"])
	}
	if record["event"] != "tls_handshake_failure" {
		t.Fatalf("event = %v", record["event"])
	}
	if record["protocol"] != "tls" {
		t.Fatalf("protocol = %v", record["protocol"])
	}
	if record["remote_ip"] != "127.0.0.1" {
		t.Fatalf("remote_ip = %v", record["remote_ip"])
	}
}
