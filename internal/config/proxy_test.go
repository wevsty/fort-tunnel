package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestProxyConfigParsing 检查代理协议、TLS 可选块、凭据与 ca_file 路径解析。
func TestProxyConfigParsing(t *testing.T) {
	clientBase := `
listens:
  - name: "proxy-client"
    mode: "client"
    listen: "127.0.0.1:2222"
    connect: "server.example.com:2200"
    protocol: "asptls"
    users:
      - "alice:secret1"
`
	cases := []struct {
		name     string
		proxy    string
		protocol ProxyProtocol
		address  string
		username string
		password string
		caFile   string
		insecure bool
	}{
		{
			name: "http",
			proxy: `
    proxy:
      protocol: "http"
      address: "127.0.0.1:8080"
`,
			protocol: ProxyProtocolHTTP,
			address:  "127.0.0.1:8080",
		},
		{
			name: "https missing tls block",
			proxy: `
    proxy:
      protocol: "HTTPS"
      address: " proxy.example:8443 "
      username: "user"
      password: "pass"
`,
			protocol: ProxyProtocolHTTPS,
			address:  "proxy.example:8443",
			username: "user",
			password: "pass",
		},
		{
			name: "https empty tls block",
			proxy: `
    proxy:
      protocol: "https"
      address: "proxy.example:8443"
      tls: {}
`,
			protocol: ProxyProtocolHTTPS,
			address:  "proxy.example:8443",
		},
		{
			name: "https tls options",
			proxy: `
    proxy:
      protocol: "https"
      address: "proxy.example:8443"
      tls:
        ca_file: "certs/proxy-ca.pem"
        insecure_skip_verify: true
`,
			protocol: ProxyProtocolHTTPS,
			address:  "proxy.example:8443",
			caFile:   "certs/proxy-ca.pem",
			insecure: true,
		},
		{
			name: "socks5",
			proxy: `
    proxy:
      protocol: " socks5 "
      address: "127.0.0.1:1080"
      username: "user"
      password: "pass"
`,
			protocol: ProxyProtocolSOCKS5,
			address:  "127.0.0.1:1080",
			username: "user",
			password: "pass",
		},
		{
			name: "empty tls block on http",
			proxy: `
    proxy:
      protocol: "http"
      address: "127.0.0.1:8080"
      tls: {}
`,
			protocol: ProxyProtocolHTTP,
			address:  "127.0.0.1:8080",
		},
		{
			name: "http ignores tls options",
			proxy: `
    proxy:
      protocol: "http"
      address: "127.0.0.1:8080"
      tls:
        ca_file: "certs/proxy-ca.pem"
        insecure_skip_verify: true
`,
			protocol: ProxyProtocolHTTP,
			address:  "127.0.0.1:8080",
			caFile:   "certs/proxy-ca.pem",
			insecure: true,
		},
		{
			name: "socks5 ignores tls options",
			proxy: `
    proxy:
      protocol: "socks5"
      address: "127.0.0.1:1080"
      tls:
        insecure_skip_verify: true
`,
			protocol: ProxyProtocolSOCKS5,
			address:  "127.0.0.1:1080",
			insecure: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.yaml")
			writeConfigFile(t, path, clientBase+tc.proxy)
			cfg, err := Load(path)
			if err != nil {
				t.Fatalf("Load returned error: %v", err)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate returned error: %v", err)
			}
			proxy := cfg.Listens[0].Proxy
			if proxy.Protocol != tc.protocol || proxy.Address != tc.address {
				t.Fatalf("unexpected proxy: %#v", proxy)
			}
			if proxy.Username != tc.username || proxy.Password != tc.password {
				t.Fatalf("unexpected credentials: %#v", proxy)
			}
			wantCA := ""
			if tc.caFile != "" {
				wantCA = filepath.Join(dir, tc.caFile)
			}
			if proxy.TLS.CAFile != wantCA || proxy.TLS.InsecureSkipVerify != tc.insecure {
				t.Fatalf("unexpected proxy TLS: %#v", proxy.TLS)
			}
		})
	}
}

// TestGlobalProxyConfig 检查全局代理默认应用到 client 条目，以及条目级覆盖与禁用。
func TestGlobalProxyConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
proxy:
  protocol: "https"
  address: "proxy.example:8443"
  username: "global-user"
  password: "global-pass"
  tls:
    ca_file: "certs/global-ca.pem"

listens:
  - name: "client-default"
    mode: "client"
    listen: "127.0.0.1:2222"
    connect: "server.example.com:2200"
    protocol: "tcp"
  - name: "client-override"
    mode: "client"
    listen: "127.0.0.1:2223"
    connect: "server.example.com:2201"
    protocol: "tcp"
    proxy:
      protocol: "http"
      address: "127.0.0.1:8080"
  - name: "client-disabled"
    mode: "client"
    listen: "127.0.0.1:2224"
    connect: "server.example.com:2202"
    protocol: "tcp"
    proxy: {}
  - name: "server"
    mode: "server"
    listen: "127.0.0.1:2200"
    connect: "127.0.0.1:22"
    protocol: "tcp"
`
	writeConfigFile(t, path, content)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	wantCA := filepath.Join(dir, "certs", "global-ca.pem")
	if cfg.Proxy.Protocol != ProxyProtocolHTTPS || cfg.Proxy.Address != "proxy.example:8443" ||
		cfg.Proxy.Username != "global-user" || cfg.Proxy.Password != "global-pass" ||
		cfg.Proxy.TLS.CAFile != wantCA {
		t.Fatalf("unexpected global proxy: %#v", cfg.Proxy)
	}
	if got := cfg.Listens[0].Proxy; got.Protocol != ProxyProtocolHTTPS || got.Address != "proxy.example:8443" ||
		got.Username != "global-user" || got.Password != "global-pass" || got.TLS.CAFile != wantCA {
		t.Fatalf("client-default proxy = %#v, want global proxy", got)
	}
	if got := cfg.Listens[1].Proxy; got.Protocol != ProxyProtocolHTTP || got.Address != "127.0.0.1:8080" {
		t.Fatalf("client-override proxy = %#v, want listener proxy", got)
	}
	if got := cfg.Listens[2].Proxy; got != (ProxyConfig{}) {
		t.Fatalf("client-disabled proxy = %#v, want empty", got)
	}
	if got := cfg.Listens[3].Proxy; got != (ProxyConfig{}) {
		t.Fatalf("server proxy = %#v, want empty", got)
	}
}

// TestGlobalProxyValidation 检查全局代理配置错误与错误协议名。
func TestGlobalProxyValidation(t *testing.T) {
	serverConfig := `
proxy:
  protocol: "http"
  address: "bad"
listens:
  - name: "server"
    mode: "server"
    listen: "127.0.0.1:2200"
    connect: "127.0.0.1:22"
    protocol: "tcp"
`
	cfg, err := Load(writeConfig(t, serverConfig))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected global proxy validation error")
	}

	badProtocol := `
proxy:
  protocol: "ftp"
  address: "127.0.0.1:8080"
listens:
  - name: "client"
    mode: "client"
    listen: "127.0.0.1:2222"
    connect: "server.example.com:2200"
    protocol: "tcp"
`
	if _, err := Load(writeConfig(t, badProtocol)); err == nil {
		t.Fatal("expected global proxy protocol parse error")
	}
}

// writeConfigFile 把内容写入指定路径，供需要检查相对路径的测试使用。
func writeConfigFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestProxyConfigValidationErrors 检查代理配置校验的各类错误分支。
func TestProxyConfigValidationErrors(t *testing.T) {
	clientBase := `
listens:
  - name: "proxy-client"
    mode: "client"
    listen: "127.0.0.1:2222"
    connect: "server.example.com:2200"
    protocol: "tcp"
`
	cases := []struct {
		name    string
		content string
		loadErr bool
	}{
		{
			name: "invalid protocol at load",
			content: clientBase + `
    proxy:
      protocol: "ftp"
      address: "127.0.0.1:1080"
`,
			loadErr: true,
		},
		{
			name: "protocol without address",
			content: clientBase + `
    proxy:
      protocol: "http"
`,
		},
		{
			name: "invalid address",
			content: clientBase + `
    proxy:
      protocol: "http"
      address: "bad"
`,
		},
		{
			name: "address without host",
			content: clientBase + `
    proxy:
      protocol: "http"
      address: ":8080"
`,
		},
		{
			name: "username without password",
			content: clientBase + `
    proxy:
      protocol: "http"
      address: "127.0.0.1:8080"
      username: "user"
`,
		},
		{
			name: "password without username",
			content: clientBase + `
    proxy:
      protocol: "http"
      address: "127.0.0.1:8080"
      password: "pass"
`,
		},
		{
			name: "socks5 username too long",
			content: clientBase + `
    proxy:
      protocol: "socks5"
      address: "127.0.0.1:1080"
      username: "` + strings.Repeat("u", 256) + `"
      password: "pass"
`,
		},
		{
			name: "socks5 password too long",
			content: clientBase + `
    proxy:
      protocol: "socks5"
      address: "127.0.0.1:1080"
      username: "user"
      password: "` + strings.Repeat("p", 256) + `"
`,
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

	// 未启用代理但填写任意代理字段时拒绝启动。
	partialCases := []string{
		`
    proxy:
      address: "127.0.0.1:8080"
`,
		`
    proxy:
      username: "user"
`,
		`
    proxy:
      password: "pass"
`,
		`
    proxy:
      tls:
        ca_file: "ca.pem"
`,
		`
    proxy:
      tls:
        insecure_skip_verify: true
`,
	}
	for i, proxyBlock := range partialCases {
		cfg, err := Load(writeConfig(t, clientBase+proxyBlock))
		if err != nil {
			t.Fatalf("case %d Load returned error: %v", i, err)
		}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("case %d expected Validate error", i)
		}
	}

	// server 条目不允许配置代理。
	serverProxy := `
listens:
  - name: "server"
    mode: "server"
    listen: "127.0.0.1:2200"
    connect: "127.0.0.1:22"
    protocol: "tcp"
    proxy:
      protocol: "http"
      address: "127.0.0.1:8080"
`
	cfg, err := Load(writeConfig(t, serverProxy))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected server proxy validation error")
	}

	// 直接构造非法协议验证 Validate 的防御性分支。
	base := baseValidConfig()
	base.Listens[0].Mode = ModeClient
	base.Listens[0].Proxy = ProxyConfig{Protocol: "ftp", Address: "127.0.0.1:8080"}
	if err := base.Validate(); err == nil {
		t.Fatal("expected invalid proxy protocol error")
	}
}
