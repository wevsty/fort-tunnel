package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fort-tunnel/internal/auth"
)

// TestLoadFileErrors 检查配置文件读取与解析错误。
func TestLoadFileErrors(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("expected read error")
	}

	badPath := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badPath, []byte("listen: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badPath); err == nil {
		t.Fatal("expected parse error")
	}
}

// TestBuildErrorBranches 检查构建配置时的各类错误分支。
func TestBuildErrorBranches(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"invalid hash", minimalServerConfig + "  hash_algorithm: \"md5\"\n"},
		{"zero allowed_time_offset", minimalServerConfig + "  allowed_time_offset: 0\n"},
		{"too large allowed_time_offset", minimalServerConfig + "  allowed_time_offset: 3601\n"},
		{"zero handshake_total_timeout", minimalServerConfig + "  handshake_total_timeout: \"0s\"\n"},
		{"zero handshake_step_timeout", minimalServerConfig + "  handshake_step_timeout: \"0s\"\n"},
		{"zero dial_timeout", minimalServerConfig + "  dial_timeout: \"0s\"\n"},
		{"negative idle_timeout", minimalServerConfig + "  idle_timeout: \"-1s\"\n"},
		{"invalid duration", minimalServerConfig + "  handshake_total_timeout: \"not-a-duration\"\n"},
		{
			"invalid user line",
			strings.Replace(minimalServerConfig, `- "alice:secret1"`, `- "alice"`, 1),
		},
		{
			"duplicate users",
			strings.Replace(minimalServerConfig, `- "alice:secret1"`, "- \"alice:secret1\"\n    - \"alice:secret2\"", 1),
		},
		{"missing users file", minimalServerConfig + "  users_file: \"missing.htpasswd\"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Load(writeConfig(t, tc.content)); err == nil {
				t.Fatal("expected Load error")
			}
		})
	}
}

// baseValidConfig 返回一个可通过服务端校验的配置。
func baseValidConfig() *Config {
	return &Config{
		Listens: []ListenerConfig{{
			Name:                  "default",
			Mode:                  ModeServer,
			Listen:                "127.0.0.1:2200",
			Connect:               "127.0.0.1:22",
			Protocol:              ProtocolASP,
			HashAlgorithm:         DefaultHashAlgorithm,
			AllowedTimeOffset:     time.Minute,
			ReplayCacheCapacity:   65536,
			HandshakeTotalTimeout: time.Second,
			HandshakeStepTimeout:  time.Second,
			DialTimeout:           time.Second,
			Users:                 []auth.User{{Name: "alice", Secret: "secret"}},
		}},
		Access: defaultAccessConfig(),
		Limit:  defaultLimitConfig(),
		Log:    LogConfig{Level: "info", Format: "text"},
	}
}

// TestValidateErrorBranches 检查 Validate 的防御性错误分支。
func TestValidateErrorBranches(t *testing.T) {
	var nilConfig *Config
	if err := nilConfig.Validate(); err == nil {
		t.Fatal("expected nil config error")
	}

	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"missing listen", func(c *Config) { c.Listens[0].Listen = "" }},
		{"invalid listen", func(c *Config) { c.Listens[0].Listen = "bad" }},
		{"missing connect", func(c *Config) { c.Listens[0].Connect = "" }},
		{"invalid connect port", func(c *Config) { c.Listens[0].Connect = "127.0.0.1:0" }},
		{"invalid server protocol", func(c *Config) { c.Listens[0].Protocol = "bogus" }},
		{"invalid client protocol", func(c *Config) {
			c.Listens[0].Mode = ModeClient
			c.Listens[0].Protocol = "bogus"
		}},
		{"invalid mode", func(c *Config) { c.Listens[0].Mode = "bogus" }},
		{"invalid hash", func(c *Config) { c.Listens[0].HashAlgorithm = "md5" }},
		{"zero allowed time offset", func(c *Config) { c.Listens[0].AllowedTimeOffset = 0 }},
		{"too large allowed time offset", func(c *Config) { c.Listens[0].AllowedTimeOffset = MaxAllowedTimeOffset + time.Second }},
		{"zero handshake total timeout", func(c *Config) { c.Listens[0].HandshakeTotalTimeout = 0 }},
		{"zero handshake step timeout", func(c *Config) { c.Listens[0].HandshakeStepTimeout = 0 }},
		{"zero dial timeout", func(c *Config) { c.Listens[0].DialTimeout = 0 }},
		{"negative idle timeout", func(c *Config) { c.Listens[0].IdleTimeout = -time.Second }},
		{"invalid cert hash", func(c *Config) {
			c.Listens[0].Mode = ModeClient
			c.Listens[0].Protocol = ProtocolTLS
			c.Listens[0].Users = nil
			c.Listens[0].TLS.CertHash = "not-hex"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseValidConfig()
			tc.mutate(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected Validate error")
			}
		})
	}
}

// TestNormalizeClientCertHashErrors 检查指纹解析错误。
func TestNormalizeClientCertHashErrors(t *testing.T) {
	if _, err := normalizeClientCertHash("zz"); err == nil {
		t.Fatal("expected hexadecimal error")
	}
	if _, err := normalizeClientCertHash("abcd"); err == nil {
		t.Fatal("expected length error")
	}
}

// TestResolvePathAbsolute 检查绝对路径直接规范化。
func TestResolvePathAbsolute(t *testing.T) {
	absolute := filepath.Join(t.TempDir(), "file.txt")
	if got := resolvePath("base", absolute); got != filepath.Clean(absolute) {
		t.Fatalf("resolvePath = %q, want %q", got, filepath.Clean(absolute))
	}
}
