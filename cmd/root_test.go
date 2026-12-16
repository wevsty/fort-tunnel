package cmd

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"fort-tunnel/internal/auth"
	"fort-tunnel/internal/config"
	"fort-tunnel/internal/version"
)

// resetRootInfoFlags 重置信息类布尔选项，避免多次 Execute 相互影响。
func resetRootInfoFlags() {
	resetCommandInfoFlags(rootCmd)
	for _, sub := range rootCmd.Commands() {
		resetCommandInfoFlags(sub)
	}
}

// resetCommandInfoFlags 重置单个命令的 help/version 选项。
func resetCommandInfoFlags(cmd *cobra.Command) {
	for _, name := range []string{"help", "version"} {
		if flag := cmd.Flags().Lookup(name); flag != nil {
			_ = flag.Value.Set("false")
			flag.Changed = false
		}
	}
}

// TestRootHelpExposesExpectedOptions 检查根命令暴露约定的信息与运行选项。
func TestRootHelpExposesExpectedOptions(t *testing.T) {
	resetRootInfoFlags()

	var output bytes.Buffer
	rootCmd.SetArgs([]string{"--help"})
	rootCmd.SetOut(&output)
	rootCmd.SetErr(&output)

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}

	help := output.String()
	for _, want := range []string{"run", "rand", "--help", "--version"} {
		if !strings.Contains(help, want) {
			t.Fatalf("help output missing %q:\n%s", want, help)
		}
	}
	for _, unwanted := range []string{"--listen", "--connect", "--protocol", "--hash-algorithm", "--log-level", "completion", "server", "client"} {
		if strings.Contains(help, unwanted) {
			t.Fatalf("help output contains unexpected token %q:\n%s", unwanted, help)
		}
	}
}

// TestRunHelpExposesConfig 检查 run 子命令暴露配置文件与调试选项。
func TestRunHelpExposesConfig(t *testing.T) {
	resetRootInfoFlags()

	var output bytes.Buffer
	rootCmd.SetArgs([]string{"run", "--help"})
	rootCmd.SetOut(&output)
	rootCmd.SetErr(&output)

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	help := output.String()
	for _, want := range []string{"--config", "--debug"} {
		if !strings.Contains(help, want) {
			t.Fatalf("run help output missing %q:\n%s", want, help)
		}
	}
}

// TestRootWithoutConfigShowsHelp 检查未提供配置文件时展示帮助。
func TestRootWithoutConfigShowsHelp(t *testing.T) {
	resetRootInfoFlags()

	previous := configPath
	configPath = ""
	defer func() {
		configPath = previous
	}()

	var output bytes.Buffer
	rootCmd.SetArgs([]string{})
	rootCmd.SetOut(&output)
	rootCmd.SetErr(&output)

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	if !strings.Contains(output.String(), "Usage:") {
		t.Fatalf("expected help output, got:\n%s", output.String())
	}
}

// TestLegacySubcommandsRejected 检查旧的 server/client 子命令已不再接受。
func TestLegacySubcommandsRejected(t *testing.T) {
	resetRootInfoFlags()

	for _, name := range []string{"server", "client"} {
		var output bytes.Buffer
		rootCmd.SetArgs([]string{name})
		rootCmd.SetOut(&output)
		rootCmd.SetErr(&output)
		if err := rootCmd.Execute(); err == nil {
			t.Fatalf("expected legacy subcommand %q to be rejected", name)
		}
	}
}

// TestVersionFlag 检查 --version 输出构建版本信息且不要求配置文件。
func TestVersionFlag(t *testing.T) {
	resetRootInfoFlags()

	var output bytes.Buffer
	rootCmd.SetArgs([]string{"--version"})
	rootCmd.SetOut(&output)
	rootCmd.SetErr(&output)

	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	if got := output.String(); !strings.Contains(got, version.String()) {
		t.Fatalf("version output %q does not contain %q", got, version.String())
	}
}

// TestRunRequiresConfig 检查未提供 --config 时明确报错。
func TestRunRequiresConfig(t *testing.T) {
	previous := configPath
	configPath = ""
	defer func() {
		configPath = previous
	}()

	if err := run(context.Background()); err == nil {
		t.Fatal("expected missing config error")
	}
}

// TestRunRejectsMissingClientCA 检查客户端 tls 配置的 CA 文件缺失时启动失败。
func TestRunRejectsMissingClientCA(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.yaml")
	content := `
listen:
  mode: client
  listen: "127.0.0.1:2200"
  connect: "server.example.com:2200"
  protocol: "tls"
  tls:
    ca_file: "missing-ca.pem"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	previous := configPath
	configPath = path
	defer func() {
		configPath = previous
	}()

	if err := run(context.Background()); err == nil {
		t.Fatal("expected missing CA file error")
	}
}

// TestBuildConnectors 检查 tcp、ASP、ASPTLS、TLS 连接器组装与客户端 TLS 配置。
func TestBuildConnectors(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	users := []auth.User{{Name: "alice", Secret: strings.Repeat("a", 32)}}
	base := config.Config{
		Tunnel: config.TunnelConfig{
			Protocol:              config.ProtocolASP,
			HashAlgorithm:         config.HashSHA3_256,
			AcceptTime:            60 * time.Second,
			HandshakeTotalTimeout: 5 * time.Second,
			DialTimeout:           2 * time.Second,
			Users:                 users,
		},
	}

	serverDialer, serverHandshaker, err := buildConnectors(&base, config.ModeServer, logger)
	if err != nil {
		t.Fatalf("server buildConnectors returned error: %v", err)
	}
	if serverDialer == nil || serverHandshaker == nil {
		t.Fatal("server connectors should not be nil")
	}

	clientDialer, clientHandshaker, err := buildConnectors(&base, config.ModeClient, logger)
	if err != nil {
		t.Fatalf("client buildConnectors returned error: %v", err)
	}
	if clientDialer == nil || clientHandshaker != nil {
		t.Fatal("client connectors are invalid")
	}

	tcpConfig := base
	tcpConfig.Tunnel.Protocol = config.ProtocolTCP
	tcpDialer, tcpHandshaker, err := buildConnectors(&tcpConfig, config.ModeServer, logger)
	if err != nil {
		t.Fatalf("tcp buildConnectors returned error: %v", err)
	}
	if tcpDialer == nil || tcpHandshaker != nil {
		t.Fatal("tcp connectors are invalid")
	}

	asptlsConfig := base
	asptlsConfig.Tunnel.Protocol = config.ProtocolASPTLS
	if _, handshaker, err := buildConnectors(&asptlsConfig, config.ModeServer, logger); err != nil {
		t.Fatalf("asptls server buildConnectors returned error: %v", err)
	} else if handshaker == nil {
		t.Fatal("asptls server handshaker is nil")
	}
	if dialer, handshaker, err := buildConnectors(&asptlsConfig, config.ModeClient, logger); err != nil {
		t.Fatalf("asptls client buildConnectors returned error: %v", err)
	} else if dialer == nil || handshaker != nil {
		t.Fatal("asptls client connectors are invalid")
	}

	tlsClient := base
	tlsClient.Tunnel.Protocol = config.ProtocolTLS
	if dialer, handshaker, err := buildConnectors(&tlsClient, config.ModeClient, logger); err != nil {
		t.Fatalf("client tls buildConnectors returned error: %v", err)
	} else if dialer == nil || handshaker != nil {
		t.Fatal("client tls connectors are invalid")
	}

	missingCA := tlsClient
	missingCA.Tunnel.TLS.CAFile = filepath.Join(t.TempDir(), "missing-ca.pem")
	if _, _, err := buildConnectors(&missingCA, config.ModeClient, logger); err == nil {
		t.Fatal("expected missing CA file error")
	}

	unsupported := base
	unsupported.Tunnel.Protocol = config.Protocol("bogus")
	if _, _, err := buildConnectors(&unsupported, config.ModeServer, logger); err == nil {
		t.Fatal("expected unsupported protocol error")
	}
}
