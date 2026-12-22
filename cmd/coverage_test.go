package cmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fort-tunnel/internal/asp"
	"fort-tunnel/internal/asptls"
	"fort-tunnel/internal/auth"
	"fort-tunnel/internal/config"
	"fort-tunnel/internal/tunnel"
)

// writeCmdConfig 写入测试配置文件并返回路径。
func writeCmdConfig(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// withConfigPath 临时设置全局配置路径。
func withConfigPath(t *testing.T, path string) {
	t.Helper()

	previous := configPath
	configPath = path
	t.Cleanup(func() {
		configPath = previous
	})
}

// stubListener 是测试用监听器。
type stubListener struct {
	addr net.Addr
}

func (l stubListener) Accept() (net.Conn, error) { return nil, errors.New("not used") }
func (l stubListener) Close() error              { return nil }
func (l stubListener) Addr() net.Addr            { return l.addr }

// runWithStubs 使用测试入口运行一次配置。
func runWithStubs(t *testing.T, path string, serve serveFunc) error {
	t.Helper()
	withConfigPath(t, path)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	listen := func(context.Context, string) (tunnel.ConnListener, error) {
		return stubListener{addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2200}}, nil
	}
	return runWith(ctx, listen, serve)
}

// TestRunWithTCPServer 检查 tcp 服务端启动与停止路径。
func TestRunWithTCPServer(t *testing.T) {
	path := writeCmdConfig(t, `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "tcp"
log:
  level: "error"
`)
	if err := runWithStubs(t, path, func(context.Context, tunnel.ServeOptions) error { return nil }); err != nil {
		t.Fatalf("runWith returned error: %v", err)
	}
}

// TestRunWithTCPClient 检查客户端模式跳过准入控制器。
func TestRunWithTCPClient(t *testing.T) {
	path := writeCmdConfig(t, `
listen:
  mode: client
  listen: "127.0.0.1:2222"
  connect: "server.example.com:2200"
  protocol: "tcp"
log:
  level: "error"
`)
	if err := runWithStubs(t, path, func(context.Context, tunnel.ServeOptions) error { return nil }); err != nil {
		t.Fatalf("runWith returned error: %v", err)
	}
}

// TestRunWithASPServer 检查 ASP 服务端路径与弱密钥警告。
func TestRunWithASPServer(t *testing.T) {
	path := writeCmdConfig(t, `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "asp"
  users:
    - "alice:short"
log:
  level: "error"
`)
	if err := runWithStubs(t, path, func(context.Context, tunnel.ServeOptions) error { return nil }); err != nil {
		t.Fatalf("runWith returned error: %v", err)
	}
}

// TestRunWithInvalidLog 检查日志级别非法时启动失败。
func TestRunWithInvalidLog(t *testing.T) {
	path := writeCmdConfig(t, `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "tcp"
log:
  level: "verbose"
`)
	if err := runWithStubs(t, path, func(context.Context, tunnel.ServeOptions) error { return nil }); err == nil {
		t.Fatal("expected invalid log level error")
	}
}

// TestRunWithValidateError 检查配置校验失败。
func TestRunWithValidateError(t *testing.T) {
	path := writeCmdConfig(t, `
listen:
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "tcp"
`)
	if err := runWithStubs(t, path, func(context.Context, tunnel.ServeOptions) error { return nil }); err == nil {
		t.Fatal("expected validation error")
	}
}

// TestRunWithMissingConfig 检查配置文件缺失。
func TestRunWithMissingConfig(t *testing.T) {
	withConfigPath(t, filepath.Join(t.TempDir(), "missing.yaml"))
	if err := run(context.Background()); err == nil {
		t.Fatal("expected read error")
	}
}

// TestRunWithMissingBlacklist 检查黑名单文件缺失时启动失败。
func TestRunWithMissingBlacklist(t *testing.T) {
	path := writeCmdConfig(t, `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "tcp"
access:
  blacklist_file: "missing-blacklist.txt"
log:
  level: "error"
`)
	if err := runWithStubs(t, path, func(context.Context, tunnel.ServeOptions) error { return nil }); err == nil {
		t.Fatal("expected blacklist error")
	}
}

// TestRunWithListenError 检查监听失败路径。
func TestRunWithListenError(t *testing.T) {
	path := writeCmdConfig(t, `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "tcp"
log:
  level: "error"
`)
	withConfigPath(t, path)
	listen := func(context.Context, string) (tunnel.ConnListener, error) {
		return nil, errors.New("listen failed")
	}
	serve := func(context.Context, tunnel.ServeOptions) error { return nil }
	if err := runWith(context.Background(), listen, serve); err == nil {
		t.Fatal("expected listen error")
	}
}

// TestRunWithServeError 检查 Serve 返回错误时的包装。
func TestRunWithServeError(t *testing.T) {
	path := writeCmdConfig(t, `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "tcp"
log:
  level: "error"
`)
	serveErr := errors.New("serve failed")
	err := runWithStubs(t, path, func(context.Context, tunnel.ServeOptions) error { return serveErr })
	if !errors.Is(err, serveErr) || !strings.Contains(err.Error(), "serve server") {
		t.Fatalf("error = %v, want wrapped serve error", err)
	}
}

// TestExecuteExitCodes 检查根命令成功与失败退出码。
func TestExecuteExitCodes(t *testing.T) {
	resetRootInfoFlags()
	t.Cleanup(func() {
		rootCmd.SetArgs(nil)
		resetRootInfoFlags()
	})

	rootCmd.SetArgs([]string{"--version"})
	var output bytes.Buffer
	rootCmd.SetOut(&output)
	rootCmd.SetErr(&output)
	if code := Execute(); code != 0 {
		t.Fatalf("Execute(--version) = %d, want 0", code)
	}

	rootCmd.SetArgs([]string{"bogus"})
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stderr
	os.Stderr = writer
	code := Execute()
	_ = writer.Close()
	os.Stderr = original
	data, _ := io.ReadAll(reader)
	_ = reader.Close()
	if code != 1 {
		t.Fatalf("Execute(bogus) = %d, want 1", code)
	}
	if !strings.Contains(string(data), "unknown command") {
		t.Fatalf("stderr = %q, want unknown command", data)
	}
}

// TestRunCommandRequiresConfig 检查 run 子命令的 RunE 路径。
func TestRunCommandRequiresConfig(t *testing.T) {
	resetRootInfoFlags()
	withConfigPath(t, "")
	if _, _, err := executeRoot(t, "run"); err == nil {
		t.Fatal("expected missing config error")
	}
}

// TestRandBase64Disabled 检查关闭 base64 且未启用 hex 时失败。
func TestRandBase64Disabled(t *testing.T) {
	resetRootInfoFlags()
	resetRandFlags(t)
	if _, _, err := executeRoot(t, "rand", "--base64=false", "32"); err == nil {
		t.Fatal("expected base64 disabled error")
	}
}

// TestHandshakeFailureReason 检查协议到失败原因的映射。
func TestHandshakeFailureReason(t *testing.T) {
	cases := map[config.Protocol]string{
		config.ProtocolASP:     "asp_authentication_failure",
		config.ProtocolASPTLS:  "asptls_handshake_failure",
		config.ProtocolHASP:    "hasp_authentication_failure",
		config.ProtocolHASPTLS: "hasptls_handshake_failure",
		config.ProtocolTLS:     "tls_handshake_failure",
		config.ProtocolTCP:     "",
	}
	for protocol, want := range cases {
		if got := handshakeFailureReason(protocol); got != want {
			t.Fatalf("handshakeFailureReason(%q) = %q, want %q", protocol, got, want)
		}
	}
}

// TestWarnWeakSecrets 检查短密钥与长密钥的警告行为。
func TestWarnWeakSecrets(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&output, nil))
	warnWeakSecrets(context.Background(), []auth.User{
		{Name: "short", Secret: "abc"},
		{Name: "long", Secret: strings.Repeat("a", minSecretBytes)},
	}, logger)

	text := output.String()
	if !strings.Contains(text, "short") {
		t.Fatalf("missing short secret warning: %s", text)
	}
	if strings.Contains(text, "user=long") {
		t.Fatalf("long secret should not warn: %s", text)
	}
}

// TestWarnReplayCacheCapacity 检查重放缓存容量预算告警：只警告不拒绝启动。
func TestWarnReplayCacheCapacity(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&output, nil))

	// 默认容量不告警。
	warnReplayCacheCapacity(context.Background(), asp.DefaultReplayCacheCapacity, logger)
	if output.Len() != 0 {
		t.Fatalf("default capacity should not warn: %s", output.String())
	}

	// 超过预算的容量仅输出警告。
	capacity := int(asp.ReplayCacheMemoryBudget/asp.ReplayCacheEntryBytes) + 1
	warnReplayCacheCapacity(context.Background(), capacity, logger)
	text := output.String()
	if !strings.Contains(text, "replay cache capacity exceeds memory budget") {
		t.Fatalf("missing capacity warning: %s", text)
	}
	if !strings.Contains(text, "capacity=") || !strings.Contains(text, "estimated_bytes=") {
		t.Fatalf("warning missing fields: %s", text)
	}
}

// TestBuildGuardBranches 检查准入控制器的构建分支。
func TestBuildGuardBranches(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	blacklistPath := filepath.Join(t.TempDir(), "block.txt")
	if err := os.WriteFile(blacklistPath, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Limit:  defaultLimitConfigForTest(),
		Access: config.AccessConfig{BlacklistFile: blacklistPath, ReloadInterval: time.Hour},
	}
	cfg.Access.Whitelist = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}

	ctx, cancel := context.WithCancel(context.Background())
	guard, err := buildGuard(ctx, cfg, logger)
	if err != nil {
		t.Fatalf("buildGuard returned error: %v", err)
	}
	if guard == nil {
		t.Fatal("guard is nil")
	}
	cancel()

	missing := &config.Config{
		Limit:  defaultLimitConfigForTest(),
		Access: config.AccessConfig{BlacklistFile: filepath.Join(t.TempDir(), "missing.txt")},
	}
	if _, err := buildGuard(context.Background(), missing, logger); err == nil {
		t.Fatal("expected blacklist error")
	}

	invalid := &config.Config{Limit: defaultLimitConfigForTest()}
	invalid.Limit.IPv4PrefixLen = 0
	if _, err := buildGuard(context.Background(), invalid, logger); err == nil {
		t.Fatal("expected limit error")
	}
}

// defaultLimitConfigForTest 返回默认 limit 配置。
func defaultLimitConfigForTest() config.LimitConfig {
	return config.LimitConfig{
		DynamicBlock: config.DynamicBlockConfig{
			Window:   10 * time.Minute,
			Duration: 0,
		},
		IPv4PrefixLen:   32,
		IPv6PrefixLen:   128,
		MaxTrackedIPs:   128,
		StateTTL:        time.Hour,
		CleanupInterval: time.Minute,
	}
}

// writeCmdCertificate 生成测试用自签证书与私钥。
func writeCmdCertificate(t *testing.T) (string, string) {
	t.Helper()

	_, privateKey, err := ed25519.GenerateKey(cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "cmd.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"cmd.test"},
	}
	der, err := x509.CreateCertificate(cryptorand.Reader, template, template, privateKey.Public(), privateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// TestBuildConnectorsErrorBranches 检查连接器组装的全部错误分支。
func TestBuildConnectorsErrorBranches(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	validUser := []auth.User{{Name: "alice", Secret: strings.Repeat("a", 32)}}
	invalidUser := []auth.User{{Name: "", Secret: "x"}}

	base := config.ListenerConfig{
		Mode:                  config.ModeServer,
		Protocol:              config.ProtocolASP,
		HashAlgorithm:         config.HashSHA3_256,
		AllowedTimeOffset:     time.Minute,
		HandshakeTotalTimeout: time.Second,
		DialTimeout:           time.Second,
		Users:                 validUser,
	}

	cases := []struct {
		name   string
		mutate func(*config.ListenerConfig)
		mode   config.Mode
	}{
		{"asp invalid hash", func(c *config.ListenerConfig) { c.HashAlgorithm = "md5" }, config.ModeServer},
		{"asp invalid registry", func(c *config.ListenerConfig) { c.Users = invalidUser }, config.ModeServer},
		{"asp invalid allowed time offset", func(c *config.ListenerConfig) { c.AllowedTimeOffset = 0 }, config.ModeServer},
		{"asp client no users", func(c *config.ListenerConfig) { c.Users = nil }, config.ModeClient},
		{"asp client invalid identity", func(c *config.ListenerConfig) { c.Users = invalidUser }, config.ModeClient},
		{"asp client invalid dialer", func(c *config.ListenerConfig) { c.HandshakeTotalTimeout = 0 }, config.ModeClient},
		{"asptls invalid hash", func(c *config.ListenerConfig) {
			c.Protocol = config.ProtocolASPTLS
			c.HashAlgorithm = "md5"
		}, config.ModeServer},
		{"asptls invalid registry", func(c *config.ListenerConfig) {
			c.Protocol = config.ProtocolASPTLS
			c.Users = invalidUser
		}, config.ModeServer},
		{"asptls invalid allowed time offset", func(c *config.ListenerConfig) {
			c.Protocol = config.ProtocolASPTLS
			c.AllowedTimeOffset = 0
		}, config.ModeServer},
		{"asptls client no users", func(c *config.ListenerConfig) {
			c.Protocol = config.ProtocolASPTLS
			c.Users = nil
		}, config.ModeClient},
		{"asptls client invalid identity", func(c *config.ListenerConfig) {
			c.Protocol = config.ProtocolASPTLS
			c.Users = invalidUser
		}, config.ModeClient},
		{"asptls client invalid dialer", func(c *config.ListenerConfig) {
			c.Protocol = config.ProtocolASPTLS
			c.HandshakeTotalTimeout = 0
		}, config.ModeClient},
		{"tls server missing certificate", func(c *config.ListenerConfig) {
			c.Protocol = config.ProtocolTLS
			c.Users = nil
		}, config.ModeServer},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.mutate(&cfg)
			cfg.Mode = tc.mode
			if _, _, err := buildConnectors(&cfg, logger); err == nil {
				t.Fatal("expected buildConnectors error")
			}
		})
	}
}

// TestBuildConnectorsTLSServer 检查透明 TLS 服务端连接器。
func TestBuildConnectorsTLSServer(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	certFile, keyFile := writeCmdCertificate(t)
	cfg := config.ListenerConfig{
		Mode:                  config.ModeServer,
		Protocol:              config.ProtocolTLS,
		HandshakeTotalTimeout: time.Second,
		DialTimeout:           time.Second,
		TLS:                   config.TLSConfig{CertFile: certFile, KeyFile: keyFile},
	}
	dialer, handshaker, err := buildConnectors(&cfg, logger)
	if err != nil {
		t.Fatalf("buildConnectors returned error: %v", err)
	}
	if dialer == nil || handshaker == nil {
		t.Fatal("TLS server connectors are invalid")
	}
}

// TestBuildConnectorsConstructorErrors 检查 ASPTLS 构造器失败会向上返回。
func TestBuildConnectorsConstructorErrors(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	originalServer := newASPTLSServer
	originalClient := newASPTLSClient
	t.Cleanup(func() {
		newASPTLSServer = originalServer
		newASPTLSClient = originalClient
	})

	constructorErr := errors.New("constructor failed")
	newASPTLSServer = func(asptls.ServerOptions) (*asptls.Server, error) {
		return nil, constructorErr
	}
	newASPTLSClient = func(asptls.ClientOptions) (*asptls.Client, error) {
		return nil, constructorErr
	}

	cfg := config.ListenerConfig{
		Mode:                  config.ModeServer,
		Protocol:              config.ProtocolASPTLS,
		HashAlgorithm:         config.HashSHA3_256,
		AllowedTimeOffset:     time.Minute,
		HandshakeTotalTimeout: time.Second,
		DialTimeout:           time.Second,
		Users:                 []auth.User{{Name: "alice", Secret: strings.Repeat("a", 32)}},
	}
	if _, _, err := buildConnectors(&cfg, logger); !errors.Is(err, constructorErr) {
		t.Fatalf("server error = %v, want constructor error", err)
	}
	cfg.Mode = config.ModeClient
	if _, _, err := buildConnectors(&cfg, logger); !errors.Is(err, constructorErr) {
		t.Fatalf("client error = %v, want constructor error", err)
	}
}
