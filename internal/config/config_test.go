package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fort-tunnel/internal/asp"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const minimalServerConfig = `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "asp"
  users:
    - "alice:secret1"
`

// TestLoadDefaults 检查默认值填充。
func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalServerConfig))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.Listens[0].HashAlgorithm != HashBLAKE2b256 {
		t.Fatalf("unexpected hash algorithm: %q", cfg.Listens[0].HashAlgorithm)
	}
	if cfg.Listens[0].AllowedTimeOffset != 60*time.Second {
		t.Fatalf("unexpected allowed_time_offset: %v", cfg.Listens[0].AllowedTimeOffset)
	}
	if cfg.Listens[0].ReplayCacheCapacity != asp.DefaultReplayCacheCapacity {
		t.Fatalf("unexpected replay_cache_capacity: %d", cfg.Listens[0].ReplayCacheCapacity)
	}
	if cfg.Listens[0].HandshakeTotalTimeout != 5*time.Second {
		t.Fatalf("unexpected handshake_total_timeout: %v", cfg.Listens[0].HandshakeTotalTimeout)
	}
	if cfg.Listens[0].DialTimeout != 10*time.Second {
		t.Fatalf("unexpected dial_timeout: %v", cfg.Listens[0].DialTimeout)
	}
	if cfg.Listens[0].IdleTimeout != 0 {
		t.Fatalf("unexpected idle_timeout: %v", cfg.Listens[0].IdleTimeout)
	}
	if cfg.Log.Level != "info" || cfg.Log.Format != "text" {
		t.Fatalf("unexpected log defaults: %#v", cfg.Log)
	}
	if len(cfg.Listens[0].Users) != 1 {
		t.Fatalf("unexpected users: %#v", cfg.Listens[0].Users)
	}
}

// TestAllowedTimeOffsetUpperBound 检查上限内接受、超出上限拒绝，且不因换算发生回绕。
func TestAllowedTimeOffsetUpperBound(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalServerConfig+"  allowed_time_offset: 3600\n"))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.Listens[0].AllowedTimeOffset != MaxAllowedTimeOffset {
		t.Fatalf("unexpected allowed_time_offset: %v", cfg.Listens[0].AllowedTimeOffset)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}

	for _, value := range []string{"3601", "86400", "18446744074"} {
		if _, err := Load(writeConfig(t, minimalServerConfig+"  allowed_time_offset: "+value+"\n")); err == nil {
			t.Fatalf("expected Load error for allowed_time_offset %s", value)
		}
	}
}

// TestUnknownFieldsIgnored 检查未知字段按约定被忽略。
func TestUnknownFieldsIgnored(t *testing.T) {
	content := minimalServerConfig + `
  unknown_field: "ignored"
unknown_top: true
log:
  unknown_log: "ignored"
`
	cfg, err := Load(writeConfig(t, content))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
}

// TestExplicitValues 检查显式配置覆盖默认值。
func TestExplicitValues(t *testing.T) {
	content := `
listen:
  mode: server
  listen: "[::]:2200"
  connect: "[::1]:22"
  protocol: "asptls"
  hash_algorithm: "sha512"
  allowed_time_offset: 30
  replay_cache_capacity: 128
  handshake_total_timeout: "3s"
  dial_timeout: "4s"
  idle_timeout: "5s"
  users:
    - "alice:secret1"
log:
  level: "debug"
  format: "json"
`
	cfg, err := Load(writeConfig(t, content))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.Listens[0].Mode != ModeServer {
		t.Fatalf("unexpected mode: %q", cfg.Listens[0].Mode)
	}
	if cfg.Listens[0].HashAlgorithm != HashSHA512 {
		t.Fatalf("unexpected hash algorithm: %q", cfg.Listens[0].HashAlgorithm)
	}
	if cfg.Listens[0].AllowedTimeOffset != 30*time.Second {
		t.Fatalf("unexpected allowed_time_offset: %v", cfg.Listens[0].AllowedTimeOffset)
	}
	if cfg.Listens[0].ReplayCacheCapacity != 128 {
		t.Fatalf("unexpected replay_cache_capacity: %d", cfg.Listens[0].ReplayCacheCapacity)
	}
	if cfg.Listens[0].HandshakeTotalTimeout != 3*time.Second {
		t.Fatalf("unexpected handshake_total_timeout: %v", cfg.Listens[0].HandshakeTotalTimeout)
	}
	if cfg.Listens[0].DialTimeout != 4*time.Second {
		t.Fatalf("unexpected dial_timeout: %v", cfg.Listens[0].DialTimeout)
	}
	if cfg.Listens[0].IdleTimeout != 5*time.Second {
		t.Fatalf("unexpected idle_timeout: %v", cfg.Listens[0].IdleTimeout)
	}
	if cfg.Log.Level != "debug" || cfg.Log.Format != "json" {
		t.Fatalf("unexpected log config: %#v", cfg.Log)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
}

// TestInvalidValuesRejected 检查协议、地址、时长和日志配置的非法值。
func TestInvalidValuesRejected(t *testing.T) {
	cases := []struct {
		name    string
		content string
		loadErr bool
	}{
		{
			name:    "invalid protocol",
			content: strings.ReplaceAll(minimalServerConfig, `"asp"`, `"bogus"`),
			loadErr: true,
		},
		{
			name:    "invalid listen address",
			content: strings.ReplaceAll(minimalServerConfig, `"127.0.0.1:2200"`, `"127.0.0.1"`),
		},
		{
			name:    "zero allowed_time_offset",
			content: minimalServerConfig + "  allowed_time_offset: 0\n",
			loadErr: true,
		},
		{
			name:    "too large allowed_time_offset",
			content: minimalServerConfig + "  allowed_time_offset: 3601\n",
			loadErr: true,
		},
		{
			name:    "wrapped allowed_time_offset",
			content: minimalServerConfig + "  allowed_time_offset: 18446744074\n",
			loadErr: true,
		},
		{
			name:    "zero replay_cache_capacity",
			content: minimalServerConfig + "  replay_cache_capacity: 0\n",
		},
		{
			name:    "negative replay_cache_capacity",
			content: minimalServerConfig + "  replay_cache_capacity: -1\n",
		},
		{
			name:    "zero handshake_total_timeout",
			content: minimalServerConfig + "  handshake_total_timeout: \"0s\"\n",
			loadErr: true,
		},
		{
			name:    "negative idle_timeout",
			content: minimalServerConfig + "  idle_timeout: \"-1s\"\n",
			loadErr: true,
		},
		{
			name:    "invalid log level",
			content: minimalServerConfig + "\nlog:\n  level: \"verbose\"\n",
		},
		{
			name:    "invalid log format",
			content: minimalServerConfig + "\nlog:\n  format: \"xml\"\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(writeConfig(t, tc.content))
			if tc.loadErr {
				if err == nil {
					t.Fatal("expected Load error")
				}
				return
			}
			if err != nil {
				t.Fatalf("Load returned error: %v", err)
			}
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected Validate error")
			}
		})
	}
}

// TestModeRequired 检查缺少监听条目 mode 时拒绝启动。
func TestModeRequired(t *testing.T) {
	content := `
listen:
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "asp"
  users:
    - "alice:secret1"
`
	cfg, err := Load(writeConfig(t, content))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected missing mode error")
	}
}

// TestClientUserCount 检查客户端 asp/asptls 必须恰好一个用户。
func TestClientUserCount(t *testing.T) {
	base := `
listen:
  mode: client
  listen: "127.0.0.1:2222"
  connect: "server.example.com:2200"
  protocol: "asp"
`
	cfg, err := Load(writeConfig(t, base))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected exactly-one-user error")
	}

	withTwo := base + `  users:
    - "alice:secret1"
    - "bob:secret2"
`
	cfg, err = Load(writeConfig(t, withTwo))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected exactly-one-user error")
	}

	withOne := base + `  users:
    - "alice:secret1"
`
	cfg, err = Load(writeConfig(t, withOne))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
}

// TestClientIgnoresReplayCacheCapacity 检查客户端忽略服务端专用的重放缓存容量。
func TestClientIgnoresReplayCacheCapacity(t *testing.T) {
	content := `
listen:
  mode: client
  listen: "127.0.0.1:2222"
  connect: "server.example.com:2200"
  protocol: "asp"
  replay_cache_capacity: 0
  users:
    - "alice:secret1"
`
	cfg, err := Load(writeConfig(t, content))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	if cfg.Listens[0].ReplayCacheCapacity != 0 {
		t.Fatalf("replay_cache_capacity = %d, want 0", cfg.Listens[0].ReplayCacheCapacity)
	}
}

// TestServerUserAndTLSRequirements 检查服务端用户和透明 TLS 证书要求。
func TestServerUserAndTLSRequirements(t *testing.T) {
	asptlsWithoutUsers := `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "asptls"
`
	cfg, err := Load(writeConfig(t, asptlsWithoutUsers))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected missing users error")
	}

	tlsWithoutCert := `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "tls"
`
	cfg, err = Load(writeConfig(t, tlsWithoutCert))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected missing certificate error")
	}

	tlsWithCert := tlsWithoutCert + `  tls:
    cert_file: "server.crt"
    key_file: "server.key"
`
	cfg, err = Load(writeConfig(t, tlsWithCert))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}

	clientTLS := `
listen:
  mode: client
  listen: "127.0.0.1:2222"
  connect: "server.example.com:2200"
  protocol: "tls"
`
	cfg, err = Load(writeConfig(t, clientTLS))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("client tls should be accepted: %v", err)
	}
}

// TestTLSRelativePaths 检查透明 TLS 证书路径按配置文件目录解析。
func TestTLSRelativePaths(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	content := `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "tls"
  tls:
    cert_file: "certs/server.crt"
    key_file: "certs/server.key"
`
	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.Listens[0].TLS.CertFile != filepath.Join(dir, "certs", "server.crt") {
		t.Fatalf("unexpected cert path: %q", cfg.Listens[0].TLS.CertFile)
	}
	if cfg.Listens[0].TLS.KeyFile != filepath.Join(dir, "certs", "server.key") {
		t.Fatalf("unexpected key path: %q", cfg.Listens[0].TLS.KeyFile)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
}

// TestUsersFileRelativePath 检查 users_file 相对路径和跨来源查重。
func TestUsersFileRelativePath(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	usersPath := filepath.Join(dir, "users.htpasswd")
	if err := os.WriteFile(usersPath, []byte("bob:secret2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	content := minimalServerConfig + `  users_file: "users.htpasswd"
`
	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if len(cfg.Listens[0].Users) != 2 {
		t.Fatalf("expected 2 users, got %d", len(cfg.Listens[0].Users))
	}
	if cfg.Listens[0].UsersFile != usersPath {
		t.Fatalf("unexpected users file path: %q", cfg.Listens[0].UsersFile)
	}

	content = `
listen:
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "asp"
  users:
    - "alice:secret1"
    - "bob:secret3"
  users_file: "users.htpasswd"
`
	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(configPath); err == nil {
		t.Fatal("expected duplicate user error")
	}
}

// TestDuplicateUsersInYAMLRejected 检查没有 users_file 时 users 列表内部的用户名重复。
func TestDuplicateUsersInYAMLRejected(t *testing.T) {
	content := `
listen:
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "asp"
  users:
    - "alice:secret1"
    - "alice:secret2"
`
	if _, err := Load(writeConfig(t, content)); err == nil {
		t.Fatal("expected duplicate user error")
	}
}

// TestIPv6Addresses 检查 IPv6 监听/后端地址按原样解析且非法地址被拒绝。
func TestIPv6Addresses(t *testing.T) {
	content := `
listen:
  mode: server
  listen: "[::]:2200"
  connect: "[::1]:22"
  protocol: "tcp"
`
	cfg, err := Load(writeConfig(t, content))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.Listens[0].Listen != "[::]:2200" {
		t.Fatalf("unexpected listen address: %q", cfg.Listens[0].Listen)
	}
	if cfg.Listens[0].Connect != "[::1]:22" {
		t.Fatalf("unexpected connect address: %q", cfg.Listens[0].Connect)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}

	invalid := strings.ReplaceAll(content, `"[::]:2200"`, `"::1:2200"`)
	invalidCfg, err := Load(writeConfig(t, invalid))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := invalidCfg.Validate(); err == nil {
		t.Fatal("expected invalid IPv6 address error")
	}
}

// TestInvalidModeRejected 检查非法 mode 在加载阶段被拒绝。
func TestInvalidModeRejected(t *testing.T) {
	content := `
listen:
  mode: "proxy"
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "tcp"
`
	if _, err := Load(writeConfig(t, content)); err == nil {
		t.Fatal("expected invalid mode error")
	}
}

// TestSHA3Algorithms 检查 SHA3 系列哈希算法配置。
func TestSHA3Algorithms(t *testing.T) {
	for _, algorithm := range []string{"sha3-256", "sha3-384", "sha3-512"} {
		t.Run(algorithm, func(t *testing.T) {
			content := `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "asp"
  hash_algorithm: "` + algorithm + `"
  users:
    - "alice:secret1"
`
			cfg, err := Load(writeConfig(t, content))
			if err != nil {
				t.Fatalf("Load returned error: %v", err)
			}
			if string(cfg.Listens[0].HashAlgorithm) != algorithm {
				t.Fatalf("hash_algorithm = %q, want %q", cfg.Listens[0].HashAlgorithm, algorithm)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate returned error: %v", err)
			}
		})
	}
}

// TestBLAKE2bAlgorithms 检查 BLAKE2b-384/512 配置。
func TestBLAKE2bAlgorithms(t *testing.T) {
	for _, algorithm := range []string{"blake2b-384", "blake2b-512"} {
		t.Run(algorithm, func(t *testing.T) {
			content := `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "asp"
  hash_algorithm: "` + algorithm + `"
  users:
    - "alice:secret1"
`
			cfg, err := Load(writeConfig(t, content))
			if err != nil {
				t.Fatalf("Load returned error: %v", err)
			}
			if string(cfg.Listens[0].HashAlgorithm) != algorithm {
				t.Fatalf("hash_algorithm = %q, want %q", cfg.Listens[0].HashAlgorithm, algorithm)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate returned error: %v", err)
			}
		})
	}
}

// TestAccessLimitDefaults 检查 access 与 limit 的默认值。
func TestAccessLimitDefaults(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalServerConfig))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.Access.ReloadInterval != time.Hour {
		t.Fatalf("reload_interval = %v", cfg.Access.ReloadInterval)
	}
	if len(cfg.Access.Whitelist) != 0 || cfg.Access.BlacklistFile != "" {
		t.Fatalf("unexpected access defaults: %#v", cfg.Access)
	}
	if cfg.Limit.IPv4PrefixLen != 32 || cfg.Limit.IPv6PrefixLen != 128 {
		t.Fatalf("unexpected prefix defaults: %#v", cfg.Limit)
	}
	if cfg.Limit.MaxTrackedIPs != 65536 {
		t.Fatalf("max_tracked_ips = %d", cfg.Limit.MaxTrackedIPs)
	}
	if cfg.Limit.StateTTL != time.Hour || cfg.Limit.CleanupInterval != time.Minute {
		t.Fatalf("unexpected state defaults: %#v", cfg.Limit)
	}
	if cfg.Limit.DynamicBlock.Window != 10*time.Minute || cfg.Limit.DynamicBlock.Duration != 0 {
		t.Fatalf("unexpected dynamic block defaults: %#v", cfg.Limit.DynamicBlock)
	}
}

// TestAccessLimitParsed 检查 access 与 limit 显式配置。
func TestAccessLimitParsed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := minimalServerConfig + `
access:
  whitelist:
    - "192.0.2.0/24"
    - "2001:db8::1"
  blacklist_file: "block.txt"
  reload_interval: "30s"
limit:
  max_connections: 100
  max_pending_auth: 20
  max_connections_per_ip: 5
  max_new_connections_per_second: 3
  new_connection_burst: 6
  dynamic_block:
    max_failures: 4
    window: "5m"
    duration: "30m"
  ipv4_prefix_len: 24
  ipv6_prefix_len: 64
  max_tracked_ips: 1024
  state_ttl: "10m"
  cleanup_interval: "15s"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}

	if len(cfg.Access.Whitelist) != 2 {
		t.Fatalf("whitelist length = %d", len(cfg.Access.Whitelist))
	}
	if cfg.Access.Whitelist[1].Bits() != 128 {
		t.Fatalf("single IPv6 should be /128: %v", cfg.Access.Whitelist[1])
	}
	if cfg.Access.BlacklistFile != filepath.Join(dir, "block.txt") {
		t.Fatalf("blacklist_file = %q", cfg.Access.BlacklistFile)
	}
	if cfg.Access.ReloadInterval != 30*time.Second {
		t.Fatalf("reload_interval = %v", cfg.Access.ReloadInterval)
	}

	if cfg.Limit.MaxConnections != 100 || cfg.Limit.MaxPendingAuth != 20 {
		t.Fatalf("unexpected connection limits: %#v", cfg.Limit)
	}
	if cfg.Limit.MaxConnectionsPerIP != 5 || cfg.Limit.MaxNewConnectionsPerSecond != 3 || cfg.Limit.NewConnectionBurst != 6 {
		t.Fatalf("unexpected per-ip limits: %#v", cfg.Limit)
	}
	if cfg.Limit.DynamicBlock.MaxFailures != 4 ||
		cfg.Limit.DynamicBlock.Window != 5*time.Minute ||
		cfg.Limit.DynamicBlock.Duration != 30*time.Minute {
		t.Fatalf("unexpected dynamic block: %#v", cfg.Limit.DynamicBlock)
	}
	if cfg.Limit.IPv4PrefixLen != 24 || cfg.Limit.IPv6PrefixLen != 64 {
		t.Fatalf("unexpected prefix lengths: %#v", cfg.Limit)
	}
	if cfg.Limit.MaxTrackedIPs != 1024 || cfg.Limit.StateTTL != 10*time.Minute || cfg.Limit.CleanupInterval != 15*time.Second {
		t.Fatalf("unexpected state config: %#v", cfg.Limit)
	}
}

// TestClientIgnoresAccessLimit 检查客户端忽略 access 与 limit 区块。
func TestClientIgnoresAccessLimit(t *testing.T) {
	base := `
listen:
  mode: client
  listen: "127.0.0.1:2222"
  connect: "127.0.0.1:2200"
  protocol: "asp"
  users:
    - "alice:secret1"
`
	cases := []string{
		base + `
access:
  whitelist:
    - "192.0.2.1"
`,
		base + `
access:
  whitelist:
    - "not-an-ip"
`,
		base + `
limit:
  max_connections: -1
`,
	}

	for i, content := range cases {
		cfg, err := Load(writeConfig(t, content))
		if err != nil {
			t.Fatalf("case %d Load returned error: %v", i, err)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("case %d Validate returned error: %v", i, err)
		}
	}
}

// TestClientTLSConfigParsed 检查客户端透明 TLS 配置字段。
func TestClientTLSConfigParsed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.yaml")
	content := `
listen:
  mode: client
  listen: "127.0.0.1:2222"
  connect: "server.example.com:2200"
  protocol: "tls"
  tls:
    ca_file: "certs/ca.pem"
    server_name: "tunnel.example.com"
    insecure_skip_verify: true
    cert_hash: "SHA256:` + strings.Repeat("AB", 32) + `"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}

	if cfg.Listens[0].TLS.CAFile != filepath.Join(dir, "certs", "ca.pem") {
		t.Fatalf("ca_file = %q", cfg.Listens[0].TLS.CAFile)
	}
	if cfg.Listens[0].TLS.ServerName != "tunnel.example.com" {
		t.Fatalf("server_name = %q", cfg.Listens[0].TLS.ServerName)
	}
	if !cfg.Listens[0].TLS.InsecureSkipVerify {
		t.Fatal("insecure_skip_verify should be true")
	}
	if cfg.Listens[0].TLS.CertHash != strings.Repeat("ab", 32) {
		t.Fatalf("cert_hash = %q", cfg.Listens[0].TLS.CertHash)
	}
}

// TestClientTLSSkipServerNameVerify 检查跳主机名校验开关的解析与约束。
func TestClientTLSSkipServerNameVerify(t *testing.T) {
	content := `
listen:
  mode: client
  listen: "127.0.0.1:2222"
  connect: "server.example.com:2200"
  protocol: "tls"
  tls:
    ca_file: "certs/ca.pem"
    skip_server_name_verify: true
`
	cfg, err := Load(writeConfig(t, content))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if !cfg.Listens[0].TLS.SkipServerNameVerify {
		t.Fatal("skip_server_name_verify should be true")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}

	invalid := []string{
		// 没有 CA 或指纹时不允许跳过主机名校验。
		`
listen:
  mode: client
  listen: "127.0.0.1:2222"
  connect: "server.example.com:2200"
  protocol: "tls"
  tls:
    skip_server_name_verify: true
`,
		// 与 insecure_skip_verify 语义冲突。
		`
listen:
  mode: client
  listen: "127.0.0.1:2222"
  connect: "server.example.com:2200"
  protocol: "tls"
  tls:
    ca_file: "certs/ca.pem"
    skip_server_name_verify: true
    insecure_skip_verify: true
`,
	}
	for i, item := range invalid {
		cfg, err := Load(writeConfig(t, item))
		if err != nil {
			t.Fatalf("case %d Load returned error: %v", i, err)
		}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("case %d expected validation error", i)
		}
	}
}

// TestInvalidAccessLimitRejected 检查 access 与 limit 的非法值。
func TestInvalidAccessLimitRejected(t *testing.T) {
	cases := []struct {
		name    string
		content string
		loadErr bool
	}{
		{
			name:    "invalid whitelist entry",
			content: minimalServerConfig + "\naccess:\n  whitelist:\n    - \"not-an-ip\"\n",
		},
		{
			name:    "negative reload interval",
			content: minimalServerConfig + "\naccess:\n  reload_interval: \"-1s\"\n",
		},
		{
			name:    "negative max connections",
			content: minimalServerConfig + "\nlimit:\n  max_connections: -1\n",
		},
		{
			name:    "pending exceeds connections",
			content: minimalServerConfig + "\nlimit:\n  max_connections: 2\n  max_pending_auth: 3\n",
		},
		{
			name:    "negative per-ip connections",
			content: minimalServerConfig + "\nlimit:\n  max_connections_per_ip: -1\n",
		},
		{
			name:    "negative new connection rate",
			content: minimalServerConfig + "\nlimit:\n  max_new_connections_per_second: -1\n",
		},
		{
			name:    "negative burst",
			content: minimalServerConfig + "\nlimit:\n  new_connection_burst: -1\n",
		},
		{
			name:    "ipv4 prefix too small",
			content: minimalServerConfig + "\nlimit:\n  ipv4_prefix_len: 0\n",
		},
		{
			name:    "ipv4 prefix too large",
			content: minimalServerConfig + "\nlimit:\n  ipv4_prefix_len: 33\n",
		},
		{
			name:    "ipv6 prefix too small",
			content: minimalServerConfig + "\nlimit:\n  ipv6_prefix_len: 0\n",
		},
		{
			name:    "ipv6 prefix too large",
			content: minimalServerConfig + "\nlimit:\n  ipv6_prefix_len: 129\n",
		},
		{
			name:    "zero max tracked ips",
			content: minimalServerConfig + "\nlimit:\n  max_tracked_ips: 0\n",
		},
		{
			name:    "negative state ttl",
			content: minimalServerConfig + "\nlimit:\n  state_ttl: \"-1s\"\n",
		},
		{
			name:    "zero cleanup interval",
			content: minimalServerConfig + "\nlimit:\n  cleanup_interval: \"0s\"\n",
		},
		{
			name:    "dynamic block without duration",
			content: minimalServerConfig + "\nlimit:\n  dynamic_block:\n    max_failures: 1\n    duration: \"0s\"\n",
		},
		{
			name:    "dynamic block without window",
			content: minimalServerConfig + "\nlimit:\n  dynamic_block:\n    max_failures: 1\n    window: \"0s\"\n    duration: \"1m\"\n",
		},
		{
			name:    "negative dynamic block window",
			content: minimalServerConfig + "\nlimit:\n  dynamic_block:\n    window: \"-1s\"\n",
		},
		{
			name:    "negative dynamic block duration",
			content: minimalServerConfig + "\nlimit:\n  dynamic_block:\n    duration: \"-1s\"\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(writeConfig(t, tc.content))
			if tc.loadErr {
				if err == nil {
					t.Fatal("expected Load error")
				}
				return
			}
			if err != nil {
				t.Fatalf("Load returned error: %v", err)
			}
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected Validate error")
			}
		})
	}
}
