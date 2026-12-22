package config

import (
	"strings"
	"testing"
)

// TestValidateEmptyListens 检查空 Config 的监听列表校验。
func TestValidateEmptyListens(t *testing.T) {
	cfg := &Config{Log: LogConfig{Level: "info", Format: "text"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected empty listens error")
	}
}

// TestLegacyListenDefaultName 检查旧 listen 单条目格式默认命名为 default。
func TestLegacyListenDefaultName(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalServerConfig))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if len(cfg.Listens) != 1 {
		t.Fatalf("len(Listens) = %d, want 1", len(cfg.Listens))
	}
	if cfg.Listens[0].Name != "default" {
		t.Fatalf("Name = %q, want default", cfg.Listens[0].Name)
	}
	if cfg.CombinedListen {
		t.Fatal("CombinedListen should be false for legacy-only config")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
}

// TestListensMultipleEntries 检查 listens 多条目独立配置与默认值。
func TestListensMultipleEntries(t *testing.T) {
	content := `
listens:
  - name: "  ssh  "
    mode: "server"
    listen: "[::]:2200"
    connect: "127.0.0.1:22"
    protocol: "asptls"
    users:
      - "alice:secret1"
  - name: "rdp"
    mode: "client"
    listen: "127.0.0.1:13389"
    connect: "server.example.com:3389"
    protocol: "hasptls"
    users:
      - "alice:secret1"
`
	cfg, err := Load(writeConfig(t, content))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.CombinedListen {
		t.Fatal("CombinedListen should be false for listens-only config")
	}
	if len(cfg.Listens) != 2 {
		t.Fatalf("len(Listens) = %d, want 2", len(cfg.Listens))
	}
	if cfg.Listens[0].Name != "ssh" || cfg.Listens[0].Mode != ModeServer {
		t.Fatalf("unexpected first listener: %#v", cfg.Listens[0])
	}
	if cfg.Listens[1].Name != "rdp" || cfg.Listens[1].Mode != ModeClient {
		t.Fatalf("unexpected second listener: %#v", cfg.Listens[1])
	}
	if cfg.Listens[0].ReplayCacheCapacity != 65536 || cfg.Listens[1].HandshakeStepTimeout != DefaultHandshakeStepTimeout {
		t.Fatalf("unexpected defaults: %#v", cfg.Listens)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
}

// TestCombinedListenAndListens 检查 listen 与 listens 同时出现时合并并标记警告。
func TestCombinedListenAndListens(t *testing.T) {
	content := minimalServerConfig + `
listens:
  - name: "client"
    mode: "client"
    listen: "127.0.0.1:2222"
    connect: "server.example.com:2200"
    protocol: "tcp"
`
	cfg, err := Load(writeConfig(t, content))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if !cfg.CombinedListen {
		t.Fatal("CombinedListen should be true")
	}
	if len(cfg.Listens) != 2 {
		t.Fatalf("len(Listens) = %d, want 2", len(cfg.Listens))
	}
	if cfg.Listens[0].Name != "default" || cfg.Listens[1].Name != "client" {
		t.Fatalf("unexpected merge order: %#v", cfg.Listens)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
}

// TestListenerValidationErrors 检查多监听条目的名称、重复项、空列表与配置错误。
func TestListenerValidationErrors(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{
			name:    "no listen blocks",
			content: "log:\n  level: info\n",
		},
		{
			name:    "empty listens",
			content: "listens: []\n",
		},
		{
			name: "missing name",
			content: `
listens:
  - mode: server
    listen: "127.0.0.1:2200"
    connect: "127.0.0.1:22"
    protocol: "tcp"
`,
		},
		{
			name: "duplicate name",
			content: `
listens:
  - name: "dup"
    mode: server
    listen: "127.0.0.1:2200"
    connect: "127.0.0.1:22"
    protocol: "tcp"
  - name: "dup"
    mode: server
    listen: "127.0.0.1:2201"
    connect: "127.0.0.1:22"
    protocol: "tcp"
`,
		},
		{
			name: "duplicate default name",
			content: minimalServerConfig + `
listens:
  - name: "default"
    mode: server
    listen: "127.0.0.1:2201"
    connect: "127.0.0.1:22"
    protocol: "tcp"
`,
		},
		{
			name: "duplicate listen address",
			content: `
listens:
  - name: "a"
    mode: server
    listen: "127.0.0.1:2200"
    connect: "127.0.0.1:22"
    protocol: "tcp"
  - name: "b"
    mode: server
    listen: "127.0.0.1:2200"
    connect: "127.0.0.1:22"
    protocol: "tcp"
`,
		},
		{
			name: "invalid second listener",
			content: `
listens:
  - name: "a"
    mode: server
    listen: "127.0.0.1:2200"
    connect: "127.0.0.1:22"
    protocol: "tcp"
  - name: "b"
    mode: server
    listen: "bad"
    connect: "127.0.0.1:22"
    protocol: "tcp"
`,
		},
		{
			name: "invalid second listener load error",
			content: `
listens:
  - name: "a"
    mode: server
    listen: "127.0.0.1:2200"
    connect: "127.0.0.1:22"
    protocol: "tcp"
  - name: "b"
    mode: server
    listen: "127.0.0.1:2201"
    connect: "127.0.0.1:22"
    protocol: "bogus"
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Load(writeConfig(t, tc.content))
			if err == nil {
				err = cfg.Validate()
			}
			if err == nil {
				t.Fatal("expected error")
			}
		})
	}

	// 额外检查 listen 单条目解析错误也带上下文。
	legacyInvalid := strings.ReplaceAll(minimalServerConfig, `"asp"`, `"bogus"`)
	if _, err := Load(writeConfig(t, legacyInvalid)); err == nil {
		t.Fatal("expected legacy listen load error")
	}
}

// TestMixedModeAccessLimitValidation 检查仅存在 client 条目时忽略 access/limit，存在 server 时校验。
func TestMixedModeAccessLimitValidation(t *testing.T) {
	invalidGlobal := `
access:
  whitelist:
    - "not-an-ip"
limit:
  max_connections: -1
`
	clientOnly := `
listens:
  - name: "client"
    mode: "client"
    listen: "127.0.0.1:2222"
    connect: "server.example.com:2200"
    protocol: "tcp"
` + invalidGlobal
	cfg, err := Load(writeConfig(t, clientOnly))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("client-only Validate returned error: %v", err)
	}

	mixed := `
listens:
  - name: "client"
    mode: "client"
    listen: "127.0.0.1:2222"
    connect: "server.example.com:2200"
    protocol: "tcp"
  - name: "server"
    mode: "server"
    listen: "127.0.0.1:2200"
    connect: "127.0.0.1:22"
    protocol: "tcp"
` + invalidGlobal
	cfg, err = Load(writeConfig(t, mixed))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected access/limit validation error for mixed config")
	}
}
