package config

import (
	"strings"
	"testing"
	"time"
)

// TestHASPProtocolConfiguration 检查 HASP/HASPTLS 协议名、默认值与用户要求。
func TestHASPProtocolConfiguration(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalServerConfig))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.Listens[0].HandshakeStepTimeout != DefaultHandshakeStepTimeout {
		t.Fatalf("handshake_step_timeout = %v, want %v", cfg.Listens[0].HandshakeStepTimeout, DefaultHandshakeStepTimeout)
	}

	for _, protocol := range []string{"hasp", "hasptls"} {
		t.Run("server "+protocol, func(t *testing.T) {
			content := `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "` + protocol + `"
  replay_cache_capacity: 0
  handshake_step_timeout: "2s"
  users:
    - "alice:secret1"
`
			cfg, err := Load(writeConfig(t, content))
			if err != nil {
				t.Fatalf("Load returned error: %v", err)
			}
			if cfg.Listens[0].Protocol != Protocol(protocol) {
				t.Fatalf("protocol = %q, want %q", cfg.Listens[0].Protocol, protocol)
			}
			if cfg.Listens[0].HandshakeStepTimeout != 2*time.Second {
				t.Fatalf("handshake_step_timeout = %v", cfg.Listens[0].HandshakeStepTimeout)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate returned error: %v", err)
			}

			withoutUsers := strings.Replace(content, "  users:\n    - \"alice:secret1\"\n", "", 1)
			cfg, err = Load(writeConfig(t, withoutUsers))
			if err != nil {
				t.Fatalf("Load returned error: %v", err)
			}
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected missing users error")
			}
		})

		t.Run("client "+protocol, func(t *testing.T) {
			content := `
listen:
  mode: client
  listen: "127.0.0.1:2222"
  connect: "server.example.com:2200"
  protocol: "` + protocol + `"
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

			withTwo := content + "    - \"bob:secret2\"\n"
			cfg, err = Load(writeConfig(t, withTwo))
			if err != nil {
				t.Fatalf("Load returned error: %v", err)
			}
			if err := cfg.Validate(); err == nil {
				t.Fatal("expected exactly-one-user error")
			}
		})
	}
}

// TestHASPUserNameValidation 检查 HASP/HASPTLS 拒绝超长和非法 UTF-8 用户名。
func TestHASPUserNameValidation(t *testing.T) {
	longName := strings.Repeat("a", 256)
	for _, protocol := range []string{"hasp", "hasptls"} {
		for _, mode := range []string{"server", "client"} {
			t.Run(mode+" "+protocol, func(t *testing.T) {
				base := `
listen:
  mode: ` + mode + `
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: "` + protocol + `"
  users:
    - "alice:secret1"
`
				cfg, err := Load(writeConfig(t, base))
				if err != nil {
					t.Fatalf("Load returned error: %v", err)
				}
				cfg.Listens[0].Users[0].Name = longName
				if err := cfg.Validate(); err == nil {
					t.Fatal("expected long user name error")
				}

				cfg, err = Load(writeConfig(t, base))
				if err != nil {
					t.Fatalf("Load returned error: %v", err)
				}
				cfg.Listens[0].Users[0].Name = string([]byte{0xff})
				if err := cfg.Validate(); err == nil {
					t.Fatal("expected invalid utf8 user name error")
				}
			})
		}
	}
}

// TestParseProtocolHASP 检查协议名大小写和空白归一化。
func TestParseProtocolHASP(t *testing.T) {
	for _, value := range []string{"HASP", " hasptls "} {
		if _, err := ParseProtocol(value); err != nil {
			t.Fatalf("ParseProtocol(%q) returned error: %v", value, err)
		}
	}
}
