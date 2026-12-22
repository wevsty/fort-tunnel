package config

import (
	"testing"

	"fort-tunnel/internal/asp"
)

// TestMissingListenerOptionsUseDefaults 检查 listen 与 listens 缺少可选参数时使用统一默认值并可启动。
func TestMissingListenerOptionsUseDefaults(t *testing.T) {
	configs := map[string]string{
		"legacy listen": `
listen:
  mode: server
  listen: "127.0.0.1:2200"
  connect: "127.0.0.1:22"
  protocol: asp
  users:
    - "alice:secret1"
`,
		"listens": `
listens:
  - name: "client"
    mode: client
    listen: "127.0.0.1:2222"
    connect: "server.example.com:2200"
    protocol: asptls
    users:
      - "alice:secret1"
`,
	}
	for name, content := range configs {
		t.Run(name, func(t *testing.T) {
			cfg, err := Load(writeConfig(t, content))
			if err != nil {
				t.Fatalf("Load returned error: %v", err)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate returned error: %v", err)
			}
			listener := cfg.Listens[0]
			if listener.AllowedTimeOffset != DefaultAllowedTimeOffset {
				t.Fatalf("AllowedTimeOffset = %v, want %v", listener.AllowedTimeOffset, DefaultAllowedTimeOffset)
			}
			if listener.ReplayCacheCapacity != asp.DefaultReplayCacheCapacity {
				t.Fatalf("ReplayCacheCapacity = %d, want %d", listener.ReplayCacheCapacity, asp.DefaultReplayCacheCapacity)
			}
			if listener.HandshakeTotalTimeout != DefaultHandshakeTotalTimeout {
				t.Fatalf("HandshakeTotalTimeout = %v, want %v", listener.HandshakeTotalTimeout, DefaultHandshakeTotalTimeout)
			}
			if listener.HandshakeStepTimeout != DefaultHandshakeStepTimeout {
				t.Fatalf("HandshakeStepTimeout = %v, want %v", listener.HandshakeStepTimeout, DefaultHandshakeStepTimeout)
			}
			if listener.DialTimeout != DefaultDialTimeout {
				t.Fatalf("DialTimeout = %v, want %v", listener.DialTimeout, DefaultDialTimeout)
			}
			if listener.IdleTimeout != DefaultIdleTimeout {
				t.Fatalf("IdleTimeout = %v, want %v", listener.IdleTimeout, DefaultIdleTimeout)
			}
		})
	}
}
