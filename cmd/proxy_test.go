package cmd

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fort-tunnel/internal/auth"
	"fort-tunnel/internal/config"
	"fort-tunnel/internal/tunnel"
)

// TestBuildConnectorsWithProxy 检查客户端条目启用代理时的连接器组装。
func TestBuildConnectorsWithProxy(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	listener := config.ListenerConfig{
		Mode:        config.ModeClient,
		Protocol:    config.ProtocolTCP,
		DialTimeout: time.Second,
		Proxy:       config.ProxyConfig{Protocol: config.ProxyProtocolHTTP, Address: "127.0.0.1:8080"},
	}
	dialer, handshaker, err := buildConnectors(&listener, logger)
	if err != nil {
		t.Fatalf("buildConnectors returned error: %v", err)
	}
	if dialer == nil || handshaker != nil {
		t.Fatal("client proxy connectors are invalid")
	}

	// HTTP 代理忽略 tls 块：不读取 CA 文件，也不启用跳过校验告警。
	listener.Proxy = config.ProxyConfig{
		Protocol: config.ProxyProtocolHTTP,
		Address:  "127.0.0.1:8080",
		TLS: config.ProxyTLSConfig{
			CAFile:             filepath.Join(t.TempDir(), "missing-ca.pem"),
			InsecureSkipVerify: true,
		},
	}
	if dialer, handshaker, err := buildConnectors(&listener, logger); err != nil {
		t.Fatalf("http with tls block returned error: %v", err)
	} else if dialer == nil || handshaker != nil {
		t.Fatal("http client proxy connectors are invalid")
	}

	// 缺少 TLS 块的 HTTPS 代理也必须可以构建。
	listener.Proxy = config.ProxyConfig{Protocol: config.ProxyProtocolHTTPS, Address: "proxy.example:8443"}
	if dialer, handshaker, err := buildConnectors(&listener, logger); err != nil {
		t.Fatalf("https without tls block returned error: %v", err)
	} else if dialer == nil || handshaker != nil {
		t.Fatal("https client proxy connectors are invalid")
	}

	// 带用户名密码的代理与认证协议组合。
	listener.Protocol = config.ProtocolASP
	listener.HashAlgorithm = config.HashSHA3_256
	listener.HandshakeTotalTimeout = time.Second
	listener.Users = []auth.User{{Name: "alice", Secret: strings.Repeat("a", 32)}}
	listener.Proxy = config.ProxyConfig{
		Protocol: config.ProxyProtocolSOCKS5,
		Address:  "127.0.0.1:1080",
		Username: "user",
		Password: "pass",
	}
	if dialer, handshaker, err := buildConnectors(&listener, logger); err != nil {
		t.Fatalf("socks5 client returned error: %v", err)
	} else if dialer == nil || handshaker != nil {
		t.Fatal("socks5 client connectors are invalid")
	}
}

// TestBuildConnectorsProxyError 检查代理构造错误会向上返回。
func TestBuildConnectorsProxyError(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	listener := config.ListenerConfig{
		Mode:        config.ModeClient,
		Protocol:    config.ProtocolTCP,
		DialTimeout: time.Second,
		Proxy: config.ProxyConfig{
			Protocol: config.ProxyProtocolHTTPS,
			Address:  "proxy.example:8443",
			TLS:      config.ProxyTLSConfig{CAFile: filepath.Join(t.TempDir(), "missing-ca.pem")},
		},
	}
	if _, _, err := buildConnectors(&listener, logger); err == nil {
		t.Fatal("expected proxy CA file error")
	}
}

// TestRunWithProxyConfig 检查带代理的客户端配置可以完成启动路径。
func TestRunWithProxyConfig(t *testing.T) {
	path := writeCmdConfig(t, `
listens:
  - name: "proxied"
    mode: "client"
    listen: "127.0.0.1:2222"
    connect: "server.example.com:2200"
    protocol: "tcp"
    proxy:
      protocol: "http"
      address: "127.0.0.1:8080"
      username: "user"
      password: "pass"
      tls: {}
log:
  level: "error"
`)
	if err := runWithStubs(t, path, func(context.Context, tunnel.ServeOptions) error { return nil }); err != nil {
		t.Fatalf("runWith returned error: %v", err)
	}
}
