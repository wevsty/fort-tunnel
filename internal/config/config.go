package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"fort-tunnel/internal/access"
	"fort-tunnel/internal/asp"
	"fort-tunnel/internal/auth"
	"go.yaml.in/yaml/v4"
)

// Mode 表示进程运行模式，必须与 server/client 子命令一致。
type Mode string

const (
	ModeServer Mode = "server"
	ModeClient Mode = "client"
)

// Protocol 表示监听端口使用的协议。
type Protocol string

const (
	ProtocolTCP     Protocol = "tcp"
	ProtocolASP     Protocol = "asp"
	ProtocolASPTLS  Protocol = "asptls"
	ProtocolHASP    Protocol = "hasp"
	ProtocolHASPTLS Protocol = "hasptls"
	ProtocolTLS     Protocol = "tls"
)

// ProxyProtocol 表示客户端前置代理协议。
type ProxyProtocol string

const (
	ProxyProtocolHTTP   ProxyProtocol = "http"
	ProxyProtocolHTTPS  ProxyProtocol = "https"
	ProxyProtocolSOCKS5 ProxyProtocol = "socks5"
)

// HashAlgorithm 表示 ASP/ASPTLS 使用的哈希算法。
type HashAlgorithm string

const (
	HashBLAKE2b256 HashAlgorithm = "blake2b-256"
	HashBLAKE2b384 HashAlgorithm = "blake2b-384"
	HashBLAKE2b512 HashAlgorithm = "blake2b-512"
	HashSHA256     HashAlgorithm = "sha256"
	HashSHA384     HashAlgorithm = "sha384"
	HashSHA512     HashAlgorithm = "sha512"
	HashSHA3_256   HashAlgorithm = "sha3-256"
	HashSHA3_384   HashAlgorithm = "sha3-384"
	HashSHA3_512   HashAlgorithm = "sha3-512"
)

const (
	DefaultAllowedTimeOffset = 60 * time.Second
	// MaxAllowedTimeOffset 是 allowed_time_offset 允许的最大值。
	// 上限用于防止畸形配置在换算成 time.Duration 时发生整数回绕。
	MaxAllowedTimeOffset         = time.Hour
	DefaultHandshakeTotalTimeout = 5 * time.Second
	DefaultHandshakeStepTimeout  = 3 * time.Second
	DefaultDialTimeout           = 10 * time.Second
	DefaultIdleTimeout           = time.Duration(0)
	DefaultHashAlgorithm         = HashBLAKE2b256
	DefaultLogLevel              = "info"
	DefaultLogFormat             = "text"

	DefaultReloadInterval     = time.Hour
	DefaultDynamicBlockWindow = 10 * time.Minute
	DefaultIPv4PrefixLen      = 32
	DefaultIPv6PrefixLen      = 128
	DefaultMaxTrackedIPs      = 65536
	DefaultStateTTL           = time.Hour
	DefaultCleanupInterval    = time.Minute

	// legacyListenerName 是旧 listen 单条目格式默认使用的名称。
	legacyListenerName = "default"
)

// Config 是经过默认值填充和基础校验的运行时配置。
type Config struct {
	Listens []ListenerConfig
	// Proxy 是全局客户端前置代理默认配置，未显式配置 proxy 的 client 条目会继承它。
	Proxy  ProxyConfig
	Access AccessConfig
	Limit  LimitConfig
	Log    LogConfig
	// CombinedListen 表示配置同时使用了 listen 与 listens，调用方应输出警告。
	CombinedListen bool

	accessErr error
}

// AccessConfig 对应 YAML 中的 access 区块。
type AccessConfig struct {
	Whitelist      []netip.Prefix
	BlacklistFile  string
	ReloadInterval time.Duration
}

// LimitConfig 对应 YAML 中的 limit 区块。
type LimitConfig struct {
	MaxConnections             int
	MaxPendingAuth             int
	MaxConnectionsPerIP        int
	MaxNewConnectionsPerSecond int
	NewConnectionBurst         int
	DynamicBlock               DynamicBlockConfig
	IPv4PrefixLen              int
	IPv6PrefixLen              int
	MaxTrackedIPs              int
	StateTTL                   time.Duration
	CleanupInterval            time.Duration
}

// DynamicBlockConfig 是失败窗口与动态拉黑参数。
type DynamicBlockConfig struct {
	MaxFailures int
	Window      time.Duration
	Duration    time.Duration
}

// ListenerConfig 对应 listens 列表中的单个监听条目或旧 listen 单条目配置。
type ListenerConfig struct {
	Name                  string
	Mode                  Mode
	Listen                string
	Connect               string
	Protocol              Protocol
	HashAlgorithm         HashAlgorithm
	AllowedTimeOffset     time.Duration
	ReplayCacheCapacity   int
	HandshakeTotalTimeout time.Duration
	HandshakeStepTimeout  time.Duration
	DialTimeout           time.Duration
	IdleTimeout           time.Duration
	Users                 []auth.User
	UsersFile             string
	TLS                   TLSConfig
	Proxy                 ProxyConfig
}

// ProxyConfig 对应客户端监听条目的前置代理配置。
type ProxyConfig struct {
	Protocol ProxyProtocol
	Address  string
	Username string
	Password string
	TLS      ProxyTLSConfig
}

// ProxyTLSConfig 对应 HTTPS 代理的 TLS 校验配置。
type ProxyTLSConfig struct {
	CAFile             string
	InsecureSkipVerify bool
}

// TLSConfig 对应透明 TLS 使用的证书与客户端校验配置。
type TLSConfig struct {
	CertFile             string
	KeyFile              string
	CAFile               string
	ServerName           string
	InsecureSkipVerify   bool
	SkipServerNameVerify bool
	CertHash             string
}

// LogConfig 对应 YAML 中的 log 区块。
type LogConfig struct {
	Level  string
	Format string
}

type rawConfig struct {
	Listen  *rawListener  `yaml:"listen"`
	Listens []rawListener `yaml:"listens"`
	Proxy   *rawProxy     `yaml:"proxy"`
	Access  *rawAccess    `yaml:"access"`
	Limit   *rawLimit     `yaml:"limit"`
	Log     rawLog        `yaml:"log"`
}

type rawListener struct {
	Name                  string    `yaml:"name"`
	Mode                  string    `yaml:"mode"`
	Listen                string    `yaml:"listen"`
	Connect               string    `yaml:"connect"`
	Protocol              string    `yaml:"protocol"`
	HashAlgorithm         string    `yaml:"hash_algorithm"`
	AllowedTimeOffset     *int      `yaml:"allowed_time_offset"`
	ReplayCacheCapacity   *int      `yaml:"replay_cache_capacity"`
	HandshakeTotalTimeout *duration `yaml:"handshake_total_timeout"`
	HandshakeStepTimeout  *duration `yaml:"handshake_step_timeout"`
	DialTimeout           *duration `yaml:"dial_timeout"`
	IdleTimeout           *duration `yaml:"idle_timeout"`
	Users                 []string  `yaml:"users"`
	UsersFile             string    `yaml:"users_file"`
	TLS                   rawTLS    `yaml:"tls"`
	Proxy                 *rawProxy `yaml:"proxy"`
}

type rawProxy struct {
	Protocol string       `yaml:"protocol"`
	Address  string       `yaml:"address"`
	Username string       `yaml:"username"`
	Password string       `yaml:"password"`
	TLS      *rawProxyTLS `yaml:"tls"`
}

type rawProxyTLS struct {
	CAFile             string `yaml:"ca_file"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify"`
}

type rawTLS struct {
	CertFile             string `yaml:"cert_file"`
	KeyFile              string `yaml:"key_file"`
	CAFile               string `yaml:"ca_file"`
	ServerName           string `yaml:"server_name"`
	InsecureSkipVerify   bool   `yaml:"insecure_skip_verify"`
	SkipServerNameVerify bool   `yaml:"skip_server_name_verify"`
	CertHash             string `yaml:"cert_hash"`
}

type rawAccess struct {
	Whitelist      []string  `yaml:"whitelist"`
	BlacklistFile  string    `yaml:"blacklist_file"`
	ReloadInterval *duration `yaml:"reload_interval"`
}

type rawLimit struct {
	MaxConnections             int             `yaml:"max_connections"`
	MaxPendingAuth             int             `yaml:"max_pending_auth"`
	MaxConnectionsPerIP        int             `yaml:"max_connections_per_ip"`
	MaxNewConnectionsPerSecond int             `yaml:"max_new_connections_per_second"`
	NewConnectionBurst         int             `yaml:"new_connection_burst"`
	DynamicBlock               rawDynamicBlock `yaml:"dynamic_block"`
	IPv4PrefixLen              *int            `yaml:"ipv4_prefix_len"`
	IPv6PrefixLen              *int            `yaml:"ipv6_prefix_len"`
	MaxTrackedIPs              *int            `yaml:"max_tracked_ips"`
	StateTTL                   *duration       `yaml:"state_ttl"`
	CleanupInterval            *duration       `yaml:"cleanup_interval"`
}

type rawDynamicBlock struct {
	MaxFailures int       `yaml:"max_failures"`
	Window      *duration `yaml:"window"`
	Duration    *duration `yaml:"duration"`
}

type rawLog struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// duration 用于把 YAML 中的 5s、1m 等字符串解析为 time.Duration。
type duration time.Duration

// UnmarshalYAML 解析 YAML 时长字符串。
func (d *duration) UnmarshalYAML(node *yaml.Node) error {
	value, err := time.ParseDuration(node.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", node.Value, err)
	}
	*d = duration(value)
	return nil
}

func (d *duration) value() time.Duration {
	return time.Duration(*d)
}

// Load 读取并解析 YAML 配置文件。
// 未知字段按 AGENTS.md 的约定忽略；路径类字段按配置文件所在目录解析。
func Load(path string) (*Config, error) {
	// #nosec G304 -- 配置文件路径由运维人员显式提供。
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	var raw rawConfig
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}

	cfg, err := raw.build(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("config %q: %w", path, err)
	}
	return cfg, nil
}

func (raw rawConfig) build(baseDir string) (*Config, error) {
	cfg := &Config{
		Log: LogConfig{
			Level:  DefaultLogLevel,
			Format: DefaultLogFormat,
		},
	}

	globalProxy, err := raw.Proxy.build(baseDir)
	if err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	cfg.Proxy = globalProxy

	if raw.Listen != nil {
		listener, err := raw.Listen.build(baseDir, globalProxy)
		if err != nil {
			return nil, fmt.Errorf("listen: %w", err)
		}
		if listener.Name == "" {
			listener.Name = legacyListenerName
		}
		cfg.Listens = append(cfg.Listens, *listener)
	}
	if raw.Listens != nil {
		if raw.Listen != nil {
			cfg.CombinedListen = true
		}
		for i := range raw.Listens {
			listener, err := raw.Listens[i].build(baseDir, globalProxy)
			if err != nil {
				return nil, fmt.Errorf("listens[%d]: %w", i, err)
			}
			cfg.Listens = append(cfg.Listens, *listener)
		}
	}
	if len(cfg.Listens) == 0 {
		return nil, fmt.Errorf("at least one listen or listens entry is required")
	}

	cfg.Access = defaultAccessConfig()
	cfg.Limit = defaultLimitConfig()

	if raw.Access != nil {
		whitelist, err := access.ParseList(raw.Access.Whitelist)
		if err != nil {
			cfg.accessErr = fmt.Errorf("access.whitelist: %w", err)
		} else {
			cfg.Access.Whitelist = whitelist
		}
		cfg.Access.BlacklistFile = resolveOptionalPath(baseDir, raw.Access.BlacklistFile)
		if raw.Access.ReloadInterval != nil {
			cfg.Access.ReloadInterval = raw.Access.ReloadInterval.value()
		}
	}

	if raw.Limit != nil {
		cfg.Limit.MaxConnections = raw.Limit.MaxConnections
		cfg.Limit.MaxPendingAuth = raw.Limit.MaxPendingAuth
		cfg.Limit.MaxConnectionsPerIP = raw.Limit.MaxConnectionsPerIP
		cfg.Limit.MaxNewConnectionsPerSecond = raw.Limit.MaxNewConnectionsPerSecond
		cfg.Limit.NewConnectionBurst = raw.Limit.NewConnectionBurst
		cfg.Limit.DynamicBlock.MaxFailures = raw.Limit.DynamicBlock.MaxFailures
		if raw.Limit.IPv4PrefixLen != nil {
			cfg.Limit.IPv4PrefixLen = *raw.Limit.IPv4PrefixLen
		}
		if raw.Limit.IPv6PrefixLen != nil {
			cfg.Limit.IPv6PrefixLen = *raw.Limit.IPv6PrefixLen
		}
		if raw.Limit.MaxTrackedIPs != nil {
			cfg.Limit.MaxTrackedIPs = *raw.Limit.MaxTrackedIPs
		}
		if raw.Limit.StateTTL != nil {
			cfg.Limit.StateTTL = raw.Limit.StateTTL.value()
		}
		if raw.Limit.CleanupInterval != nil {
			cfg.Limit.CleanupInterval = raw.Limit.CleanupInterval.value()
		}
		if raw.Limit.DynamicBlock.Window != nil {
			cfg.Limit.DynamicBlock.Window = raw.Limit.DynamicBlock.Window.value()
		}
		if raw.Limit.DynamicBlock.Duration != nil {
			cfg.Limit.DynamicBlock.Duration = raw.Limit.DynamicBlock.Duration.value()
		}
	}

	if strings.TrimSpace(raw.Log.Level) != "" {
		cfg.Log.Level = strings.ToLower(strings.TrimSpace(raw.Log.Level))
	}
	if strings.TrimSpace(raw.Log.Format) != "" {
		cfg.Log.Format = strings.ToLower(strings.TrimSpace(raw.Log.Format))
	}

	return cfg, nil
}

// build 解析单个原始代理配置块。
func (raw *rawProxy) build(baseDir string) (ProxyConfig, error) {
	if raw == nil {
		return ProxyConfig{}, nil
	}
	proxyProtocol, err := parseProxyProtocol(raw.Protocol)
	if err != nil {
		return ProxyConfig{}, err
	}
	proxy := ProxyConfig{
		Protocol: proxyProtocol,
		Address:  strings.TrimSpace(raw.Address),
		Username: raw.Username,
		Password: raw.Password,
	}
	if raw.TLS != nil {
		proxy.TLS.CAFile = resolveOptionalPath(baseDir, raw.TLS.CAFile)
		proxy.TLS.InsecureSkipVerify = raw.TLS.InsecureSkipVerify
	}
	return proxy, nil
}

// build 把单个原始监听条目转换为带默认值的配置。
func (raw rawListener) build(baseDir string, fallbackProxy ProxyConfig) (*ListenerConfig, error) {
	listener := &ListenerConfig{
		Name:                  strings.TrimSpace(raw.Name),
		Listen:                strings.TrimSpace(raw.Listen),
		Connect:               strings.TrimSpace(raw.Connect),
		AllowedTimeOffset:     DefaultAllowedTimeOffset,
		ReplayCacheCapacity:   asp.DefaultReplayCacheCapacity,
		HandshakeTotalTimeout: DefaultHandshakeTotalTimeout,
		HandshakeStepTimeout:  DefaultHandshakeStepTimeout,
		DialTimeout:           DefaultDialTimeout,
		IdleTimeout:           DefaultIdleTimeout,
	}

	if strings.TrimSpace(raw.Mode) != "" {
		mode, err := ParseMode(raw.Mode)
		if err != nil {
			return nil, err
		}
		listener.Mode = mode
	}

	protocol, err := ParseProtocol(raw.Protocol)
	if err != nil {
		return nil, err
	}
	listener.Protocol = protocol

	hashAlgorithm, err := ParseHashAlgorithm(raw.HashAlgorithm)
	if err != nil {
		return nil, err
	}
	listener.HashAlgorithm = hashAlgorithm

	if raw.AllowedTimeOffset != nil {
		if err := validateAllowedTimeOffset(*raw.AllowedTimeOffset); err != nil {
			return nil, err
		}
		listener.AllowedTimeOffset = time.Duration(*raw.AllowedTimeOffset) * time.Second
	}
	if raw.ReplayCacheCapacity != nil {
		listener.ReplayCacheCapacity = *raw.ReplayCacheCapacity
	}
	if raw.HandshakeTotalTimeout != nil {
		listener.HandshakeTotalTimeout = raw.HandshakeTotalTimeout.value()
		if listener.HandshakeTotalTimeout <= 0 {
			return nil, fmt.Errorf("handshake_total_timeout must be positive")
		}
	}
	if raw.HandshakeStepTimeout != nil {
		listener.HandshakeStepTimeout = raw.HandshakeStepTimeout.value()
		if listener.HandshakeStepTimeout <= 0 {
			return nil, fmt.Errorf("handshake_step_timeout must be positive")
		}
	}
	if raw.DialTimeout != nil {
		listener.DialTimeout = raw.DialTimeout.value()
		if listener.DialTimeout <= 0 {
			return nil, fmt.Errorf("dial_timeout must be positive")
		}
	}
	if raw.IdleTimeout != nil {
		listener.IdleTimeout = raw.IdleTimeout.value()
		if listener.IdleTimeout < 0 {
			return nil, fmt.Errorf("idle_timeout must not be negative")
		}
	}

	users, err := auth.ParseUsers(raw.Users)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(raw.UsersFile) != "" {
		usersFile := resolvePath(baseDir, strings.TrimSpace(raw.UsersFile))
		fileUsers, err := auth.ParseUsersFile(usersFile)
		if err != nil {
			return nil, err
		}
		users, err = auth.Merge(users, fileUsers)
		if err != nil {
			return nil, err
		}
		listener.UsersFile = usersFile
	} else {
		// 即使没有 users_file，也要检查 users 列表内部的用户名重复。
		users, err = auth.Merge(users)
		if err != nil {
			return nil, err
		}
	}
	listener.Users = users

	listener.TLS = TLSConfig{
		CertFile:             resolveOptionalPath(baseDir, raw.TLS.CertFile),
		KeyFile:              resolveOptionalPath(baseDir, raw.TLS.KeyFile),
		CAFile:               resolveOptionalPath(baseDir, raw.TLS.CAFile),
		ServerName:           strings.TrimSpace(raw.TLS.ServerName),
		InsecureSkipVerify:   raw.TLS.InsecureSkipVerify,
		SkipServerNameVerify: raw.TLS.SkipServerNameVerify,
		CertHash:             strings.TrimSpace(raw.TLS.CertHash),
	}

	if raw.Proxy != nil {
		proxyConfig, err := raw.Proxy.build(baseDir)
		if err != nil {
			return nil, fmt.Errorf("proxy: %w", err)
		}
		listener.Proxy = proxyConfig
	} else if listener.Mode == ModeClient {
		listener.Proxy = fallbackProxy
	}

	return listener, nil
}

// ParseMode 解析运行模式。
func ParseMode(value string) (Mode, error) {
	switch Mode(strings.ToLower(strings.TrimSpace(value))) {
	case ModeServer:
		return ModeServer, nil
	case ModeClient:
		return ModeClient, nil
	default:
		return "", fmt.Errorf("invalid mode %q", value)
	}
}

// parseProxyProtocol 解析客户端前置代理协议名。
func parseProxyProtocol(value string) (ProxyProtocol, error) {
	protocol := ProxyProtocol(strings.ToLower(strings.TrimSpace(value)))
	switch protocol {
	case "", ProxyProtocolHTTP, ProxyProtocolHTTPS, ProxyProtocolSOCKS5:
		return protocol, nil
	default:
		return "", fmt.Errorf("invalid proxy.protocol %q", value)
	}
}

// ParseProtocol 解析协议名。
func ParseProtocol(value string) (Protocol, error) {
	protocol := Protocol(strings.ToLower(strings.TrimSpace(value)))
	switch protocol {
	case ProtocolTCP, ProtocolASP, ProtocolASPTLS, ProtocolHASP, ProtocolHASPTLS, ProtocolTLS:
		return protocol, nil
	default:
		return "", fmt.Errorf("invalid protocol %q", value)
	}
}

// ParseHashAlgorithm 解析哈希算法名；空值和 auto 都解析为默认算法。
func ParseHashAlgorithm(value string) (HashAlgorithm, error) {
	algorithm := HashAlgorithm(strings.ToLower(strings.TrimSpace(value)))
	if algorithm == "" || algorithm == "auto" {
		return DefaultHashAlgorithm, nil
	}
	switch algorithm {
	case HashBLAKE2b256, HashBLAKE2b384, HashBLAKE2b512, HashSHA256, HashSHA384, HashSHA512, HashSHA3_256, HashSHA3_384, HashSHA3_512:
		return algorithm, nil
	default:
		return "", fmt.Errorf("invalid hash_algorithm %q", value)
	}
}

// Validate 校验全部监听条目以及共享的 access、limit、log 配置。
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("config is nil")
	}
	if len(c.Listens) == 0 {
		return fmt.Errorf("at least one listen or listens entry is required")
	}
	if err := validateProxyConfig(ModeClient, c.Proxy); err != nil {
		return err
	}

	names := make(map[string]struct{}, len(c.Listens))
	addresses := make(map[string]struct{}, len(c.Listens))
	hasServer := false
	for i := range c.Listens {
		listener := &c.Listens[i]
		listener.Name = strings.TrimSpace(listener.Name)
		if listener.Name == "" {
			return fmt.Errorf("listens[%d]: name is required", i)
		}
		if _, exists := names[listener.Name]; exists {
			return fmt.Errorf("duplicate listener name %q", listener.Name)
		}
		names[listener.Name] = struct{}{}

		if err := validateListener(i, listener); err != nil {
			return err
		}
		if _, exists := addresses[listener.Listen]; exists {
			return fmt.Errorf("duplicate listen address %q", listener.Listen)
		}
		addresses[listener.Listen] = struct{}{}
		if listener.Mode == ModeServer {
			hasServer = true
		}
	}

	if hasServer {
		if c.accessErr != nil {
			return c.accessErr
		}
		if err := validateAccessConfig(c.Access); err != nil {
			return err
		}
		if err := validateLimitConfig(c.Limit); err != nil {
			return err
		}
	}
	if err := validateLog(c.Log); err != nil {
		return err
	}
	return nil
}

// validateListener 校验单个监听条目的模式、地址、协议、用户、TLS 与超时配置。
func validateListener(index int, listener *ListenerConfig) error {
	if err := validateListenerConfig(listener); err != nil {
		return fmt.Errorf("listens[%d] (%s): %w", index, listener.Name, err)
	}
	return nil
}

// validateListenerConfig 执行单个监听条目的实际字段校验。
func validateListenerConfig(listener *ListenerConfig) error {
	if listener.Mode == "" {
		return fmt.Errorf("mode is required")
	}
	if err := validateAddress("listen", listener.Listen); err != nil {
		return err
	}
	if err := validateAddress("connect", listener.Connect); err != nil {
		return err
	}
	if err := validateProxyConfig(listener.Mode, listener.Proxy); err != nil {
		return err
	}

	switch listener.Mode {
	case ModeServer:
		switch listener.Protocol {
		case ProtocolTCP, ProtocolASP, ProtocolASPTLS, ProtocolHASP, ProtocolHASPTLS, ProtocolTLS:
		default:
			return fmt.Errorf("protocol %q is not supported in server mode", listener.Protocol)
		}
		if protocolRequiresUsers(listener.Protocol) && len(listener.Users) == 0 {
			return fmt.Errorf("server protocol %q requires at least one user", listener.Protocol)
		}
		if listener.Protocol == ProtocolTLS && (listener.TLS.CertFile == "" || listener.TLS.KeyFile == "") {
			return fmt.Errorf("server protocol %q requires tls.cert_file and tls.key_file", listener.Protocol)
		}
		if protocolUsesHASPUserName(listener.Protocol) {
			if err := validateHASPUserNames(listener.Users); err != nil {
				return err
			}
		}
	case ModeClient:
		switch listener.Protocol {
		case ProtocolTCP, ProtocolASP, ProtocolASPTLS, ProtocolHASP, ProtocolHASPTLS, ProtocolTLS:
		default:
			return fmt.Errorf("protocol %q is not supported in client mode", listener.Protocol)
		}
		if protocolRequiresUsers(listener.Protocol) && len(listener.Users) != 1 {
			return fmt.Errorf("client protocol %q requires exactly one user", listener.Protocol)
		}
		if listener.Protocol == ProtocolTLS {
			normalized, err := normalizeClientCertHash(listener.TLS.CertHash)
			if err != nil {
				return fmt.Errorf("tls.cert_hash: %w", err)
			}
			listener.TLS.CertHash = normalized
			// 跳主机名校验时仍必须有链校验或指纹校验，避免退化为完全不校验身份。
			if listener.TLS.SkipServerNameVerify && listener.TLS.CAFile == "" && listener.TLS.CertHash == "" {
				return fmt.Errorf("tls.skip_server_name_verify requires tls.ca_file or tls.cert_hash")
			}
			// 两个开关语义冲突：一个要求验链，一个要求完全跳过 PKI。
			if listener.TLS.SkipServerNameVerify && listener.TLS.InsecureSkipVerify {
				return fmt.Errorf("tls.skip_server_name_verify conflicts with tls.insecure_skip_verify")
			}
		}
		if protocolUsesHASPUserName(listener.Protocol) {
			if err := validateHASPUserNames(listener.Users); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("invalid mode %q", listener.Mode)
	}

	switch listener.HashAlgorithm {
	case HashBLAKE2b256, HashBLAKE2b384, HashBLAKE2b512, HashSHA256, HashSHA384, HashSHA512, HashSHA3_256, HashSHA3_384, HashSHA3_512:
	default:
		return fmt.Errorf("invalid hash_algorithm %q", listener.HashAlgorithm)
	}
	if listener.AllowedTimeOffset <= 0 {
		return fmt.Errorf("allowed_time_offset must be positive")
	}
	if listener.AllowedTimeOffset > MaxAllowedTimeOffset {
		return fmt.Errorf("allowed_time_offset must not exceed %d seconds", maxAllowedOffsetSeconds())
	}
	if listener.HandshakeTotalTimeout <= 0 {
		return fmt.Errorf("handshake_total_timeout must be positive")
	}
	if listener.HandshakeStepTimeout <= 0 {
		return fmt.Errorf("handshake_step_timeout must be positive")
	}
	if listener.DialTimeout <= 0 {
		return fmt.Errorf("dial_timeout must be positive")
	}
	if listener.IdleTimeout < 0 {
		return fmt.Errorf("idle_timeout must not be negative")
	}
	if listener.Mode == ModeServer && protocolUsesReplayCache(listener.Protocol) && listener.ReplayCacheCapacity <= 0 {
		return fmt.Errorf("replay_cache_capacity must be positive")
	}
	return nil
}

// proxyConfigured 报告监听条目是否填写了任何代理配置。
func proxyConfigured(proxy ProxyConfig) bool {
	return proxy.Protocol != "" ||
		proxy.Address != "" ||
		proxy.Username != "" ||
		proxy.Password != "" ||
		proxy.TLS.CAFile != "" ||
		proxy.TLS.InsecureSkipVerify
}

// validateProxyConfig 校验客户端前置代理配置。
func validateProxyConfig(mode Mode, proxy ProxyConfig) error {
	if !proxyConfigured(proxy) {
		return nil
	}
	if mode == ModeServer {
		return fmt.Errorf("proxy is only supported in client mode")
	}
	switch proxy.Protocol {
	case ProxyProtocolHTTP, ProxyProtocolHTTPS, ProxyProtocolSOCKS5:
	default:
		return fmt.Errorf("invalid proxy.protocol %q", proxy.Protocol)
	}
	if err := validateAddress("proxy.address", proxy.Address); err != nil {
		return err
	}
	host, _, _ := net.SplitHostPort(proxy.Address)
	if host == "" {
		return fmt.Errorf("proxy.address requires a host")
	}
	if (proxy.Username == "") != (proxy.Password == "") {
		return fmt.Errorf("proxy.username and proxy.password must be set together")
	}
	if proxy.Protocol == ProxyProtocolSOCKS5 && (len(proxy.Username) > 255 || len(proxy.Password) > 255) {
		return fmt.Errorf("proxy username and password must not exceed 255 bytes for socks5")
	}
	return nil
}

// protocolRequiresUsers 报告协议是否使用用户表认证。
func protocolRequiresUsers(protocol Protocol) bool {
	switch protocol {
	case ProtocolASP, ProtocolASPTLS, ProtocolHASP, ProtocolHASPTLS:
		return true
	default:
		return false
	}
}

// protocolUsesReplayCache 报告协议是否使用时间戳重放缓存。
func protocolUsesReplayCache(protocol Protocol) bool {
	return protocol == ProtocolASP || protocol == ProtocolASPTLS
}

// protocolUsesHASPUserName 报告协议是否在握手中传输 USER_NAME。
func protocolUsesHASPUserName(protocol Protocol) bool {
	return protocol == ProtocolHASP || protocol == ProtocolHASPTLS
}

// validateHASPUserNames 校验 HASP/HASPTLS 用户名符合长度与 UTF-8 要求。
func validateHASPUserNames(users []auth.User) error {
	for _, user := range users {
		if len(user.Name) == 0 || len(user.Name) > 255 || !utf8.ValidString(user.Name) {
			return fmt.Errorf("user name for hasp/hasptls must be 1..255 bytes of valid UTF-8")
		}
	}
	return nil
}

// validateAllowedTimeOffset 校验 allowed_time_offset 的秒数范围。
// 上限保证秒数换算成 time.Duration 时不会回绕。
func validateAllowedTimeOffset(seconds int) error {
	if seconds <= 0 {
		return fmt.Errorf("allowed_time_offset must be positive")
	}
	if seconds > maxAllowedOffsetSeconds() {
		return fmt.Errorf("allowed_time_offset must not exceed %d seconds", maxAllowedOffsetSeconds())
	}
	return nil
}

// maxAllowedOffsetSeconds 返回 allowed_time_offset 允许的最大秒数。
func maxAllowedOffsetSeconds() int {
	return int(MaxAllowedTimeOffset / time.Second)
}

func validateAddress(field, address string) error {
	if address == "" {
		return fmt.Errorf("%s is required", field)
	}
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", field, address, err)
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return fmt.Errorf("invalid %s port %q", field, port)
	}
	return nil
}

func validateLog(log LogConfig) error {
	switch log.Level {
	case "debug", "info", "warn", "warning", "error":
	default:
		return fmt.Errorf("invalid log.level %q", log.Level)
	}
	switch log.Format {
	case "text", "json":
	default:
		return fmt.Errorf("invalid log.format %q", log.Format)
	}
	return nil
}

// normalizeClientCertHash 规范化客户端证书 SHA-256 指纹。
func normalizeClientCertHash(value string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if normalized == "" {
		return "", nil
	}
	normalized = strings.TrimPrefix(normalized, "sha256:")
	normalized = strings.ReplaceAll(normalized, ":", "")
	decoded, err := hex.DecodeString(normalized)
	if err != nil {
		return "", fmt.Errorf("invalid hexadecimal fingerprint")
	}
	if len(decoded) != sha256.Size {
		return "", fmt.Errorf("SHA-256 fingerprint must be %d bytes", sha256.Size)
	}
	return hex.EncodeToString(decoded), nil
}

// defaultAccessConfig 返回 access 区块的默认值。
func defaultAccessConfig() AccessConfig {
	return AccessConfig{ReloadInterval: DefaultReloadInterval}
}

// defaultLimitConfig 返回 limit 区块的默认值。
func defaultLimitConfig() LimitConfig {
	return LimitConfig{
		DynamicBlock: DynamicBlockConfig{
			Window: DefaultDynamicBlockWindow,
		},
		IPv4PrefixLen:   DefaultIPv4PrefixLen,
		IPv6PrefixLen:   DefaultIPv6PrefixLen,
		MaxTrackedIPs:   DefaultMaxTrackedIPs,
		StateTTL:        DefaultStateTTL,
		CleanupInterval: DefaultCleanupInterval,
	}
}

// validateAccessConfig 校验 access 区块。
func validateAccessConfig(config AccessConfig) error {
	if config.ReloadInterval < 0 {
		return fmt.Errorf("access.reload_interval must not be negative")
	}
	return nil
}

// validateLimitConfig 校验 limit 区块。
func validateLimitConfig(config LimitConfig) error {
	values := []struct {
		name  string
		value int
	}{
		{"limit.max_connections", config.MaxConnections},
		{"limit.max_pending_auth", config.MaxPendingAuth},
		{"limit.max_connections_per_ip", config.MaxConnectionsPerIP},
		{"limit.max_new_connections_per_second", config.MaxNewConnectionsPerSecond},
		{"limit.new_connection_burst", config.NewConnectionBurst},
		{"limit.dynamic_block.max_failures", config.DynamicBlock.MaxFailures},
	}
	for _, item := range values {
		if item.value < 0 {
			return fmt.Errorf("%s must not be negative", item.name)
		}
	}

	if config.IPv4PrefixLen < 1 || config.IPv4PrefixLen > 32 {
		return fmt.Errorf("limit.ipv4_prefix_len must be between 1 and 32")
	}
	if config.IPv6PrefixLen < 1 || config.IPv6PrefixLen > 128 {
		return fmt.Errorf("limit.ipv6_prefix_len must be between 1 and 128")
	}
	if config.MaxTrackedIPs <= 0 {
		return fmt.Errorf("limit.max_tracked_ips must be positive")
	}
	if config.StateTTL < 0 {
		return fmt.Errorf("limit.state_ttl must not be negative")
	}
	if config.CleanupInterval <= 0 {
		return fmt.Errorf("limit.cleanup_interval must be positive")
	}
	if config.MaxConnections > 0 && config.MaxPendingAuth > 0 && config.MaxPendingAuth > config.MaxConnections {
		return fmt.Errorf("limit.max_pending_auth must not exceed limit.max_connections")
	}
	if config.DynamicBlock.Window < 0 {
		return fmt.Errorf("limit.dynamic_block.window must not be negative")
	}
	if config.DynamicBlock.Duration < 0 {
		return fmt.Errorf("limit.dynamic_block.duration must not be negative")
	}
	if config.DynamicBlock.MaxFailures > 0 {
		if config.DynamicBlock.Window <= 0 {
			return fmt.Errorf("limit.dynamic_block.window must be positive when dynamic blocking is enabled")
		}
		if config.DynamicBlock.Duration <= 0 {
			return fmt.Errorf("limit.dynamic_block.duration must be positive when dynamic blocking is enabled")
		}
	}
	return nil
}

func resolvePath(baseDir, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(baseDir, path)
}

func resolveOptionalPath(baseDir, path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	return resolvePath(baseDir, path)
}
