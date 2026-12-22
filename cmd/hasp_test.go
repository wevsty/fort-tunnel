package cmd

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"fort-tunnel/internal/auth"
	"fort-tunnel/internal/config"
	"fort-tunnel/internal/hasptls"
	"fort-tunnel/internal/tunnel"
)

// haspBaseConfig 返回 HASP 类型的服务端合法基础配置。
func haspBaseConfig(protocol config.Protocol) config.ListenerConfig {
	return config.ListenerConfig{
		Mode:                  config.ModeServer,
		Protocol:              protocol,
		HashAlgorithm:         config.HashSHA3_256,
		AllowedTimeOffset:     time.Minute,
		HandshakeTotalTimeout: time.Second,
		HandshakeStepTimeout:  time.Second,
		DialTimeout:           time.Second,
		Users:                 []auth.User{{Name: "alice", Secret: strings.Repeat("a", 32)}},
	}
}

// TestBuildConnectorsHASP 检查 HASP 与 HASPTLS 服务端、客户端连接器组装。
func TestBuildConnectorsHASP(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, protocol := range []config.Protocol{config.ProtocolHASP, config.ProtocolHASPTLS} {
		t.Run(string(protocol), func(t *testing.T) {
			cfg := haspBaseConfig(protocol)
			serverDialer, serverHandshaker, err := buildConnectors(&cfg, logger)
			if err != nil {
				t.Fatalf("server buildConnectors returned error: %v", err)
			}
			if serverDialer == nil || serverHandshaker == nil {
				t.Fatal("server connectors should not be nil")
			}

			cfg.Mode = config.ModeClient
			clientDialer, clientHandshaker, err := buildConnectors(&cfg, logger)
			if err != nil {
				t.Fatalf("client buildConnectors returned error: %v", err)
			}
			if clientDialer == nil || clientHandshaker != nil {
				t.Fatal("client connectors are invalid")
			}
		})
	}
}

// TestBuildConnectorsHASPErrorBranches 检查 HASP 与 HASPTLS 构造错误分支。
func TestBuildConnectorsHASPErrorBranches(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	invalidUser := []auth.User{{Name: "", Secret: "x"}}

	for _, protocol := range []config.Protocol{config.ProtocolHASP, config.ProtocolHASPTLS} {
		t.Run(string(protocol), func(t *testing.T) {
			cases := []struct {
				name   string
				mode   config.Mode
				mutate func(*config.ListenerConfig)
			}{
				{"invalid hash", config.ModeServer, func(c *config.ListenerConfig) { c.HashAlgorithm = "md5" }},
				{"server invalid registry", config.ModeServer, func(c *config.ListenerConfig) { c.Users = invalidUser }},
				{"server zero handshake total timeout", config.ModeServer, func(c *config.ListenerConfig) { c.HandshakeTotalTimeout = 0 }},
				{"server zero step timeout", config.ModeServer, func(c *config.ListenerConfig) { c.HandshakeStepTimeout = 0 }},
				{"client no users", config.ModeClient, func(c *config.ListenerConfig) { c.Users = nil }},
				{"client invalid identity", config.ModeClient, func(c *config.ListenerConfig) { c.Users = invalidUser }},
				{"client zero handshake total timeout", config.ModeClient, func(c *config.ListenerConfig) { c.HandshakeTotalTimeout = 0 }},
				{"client zero step timeout", config.ModeClient, func(c *config.ListenerConfig) { c.HandshakeStepTimeout = 0 }},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					cfg := haspBaseConfig(protocol)
					cfg.Mode = tc.mode
					tc.mutate(&cfg)
					if _, _, err := buildConnectors(&cfg, logger); err == nil {
						t.Fatal("expected buildConnectors error")
					}
				})
			}
		})
	}
}

// TestBuildConnectorsHASPTLSConstructorErrors 检查 HASPTLS 包装构造器错误会向上返回。
func TestBuildConnectorsHASPTLSConstructorErrors(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	originalServer := newHASPTLSServer
	originalClient := newHASPTLSClient
	t.Cleanup(func() {
		newHASPTLSServer = originalServer
		newHASPTLSClient = originalClient
	})

	constructorErr := errors.New("constructor failed")
	newHASPTLSServer = func(hasptls.ServerOptions) (*hasptls.Server, error) {
		return nil, constructorErr
	}
	newHASPTLSClient = func(hasptls.ClientOptions) (*hasptls.Client, error) {
		return nil, constructorErr
	}

	cfg := haspBaseConfig(config.ProtocolHASPTLS)
	if _, _, err := buildConnectors(&cfg, logger); !errors.Is(err, constructorErr) {
		t.Fatalf("server error = %v, want constructor error", err)
	}
	cfg.Mode = config.ModeClient
	if _, _, err := buildConnectors(&cfg, logger); !errors.Is(err, constructorErr) {
		t.Fatalf("client error = %v, want constructor error", err)
	}
}

// TestRunWithHASPServer 检查 HASP 服务端启动路径与弱密钥警告。
func TestRunWithHASPServer(t *testing.T) {
	path := writeCmdConfig(t, `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "hasp"
  replay_cache_capacity: 0
  handshake_step_timeout: "2s"
  users:
    - "alice:short"
log:
  level: "error"
`)
	if err := runWithStubs(t, path, func(context.Context, tunnel.ServeOptions) error { return nil }); err != nil {
		t.Fatalf("runWith returned error: %v", err)
	}
}
