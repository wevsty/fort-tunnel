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
	DefaultAcceptTime = 60 * time.Second
	// MaxAcceptTime 是 accept_time 允许的最大值。
	// 上限用于防止畸形配置在换算成 time.Duration 时发生整数回绕。
	MaxAcceptTime                = time.Hour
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
)

// Config 是经过默认值填充和基础校验的运行时配置。
type Config struct {
	Mode   Mode
	Tunnel TunnelConfig
	Access AccessConfig
	Limit  LimitConfig
	Log    LogConfig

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

// TunnelConfig 对应 YAML 中的 listen 区块。
type TunnelConfig struct {
	Listen                string
	Connect               string
	Protocol              Protocol
	HashAlgorithm         HashAlgorithm
	AcceptTime            time.Duration
	ReplayCacheCapacity   int
	HandshakeTotalTimeout time.Duration
	HandshakeStepTimeout  time.Duration
	DialTimeout           time.Duration
	IdleTimeout           time.Duration
	Users                 []auth.User
	UsersFile             string
	TLS                   TLSConfig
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
	Listen rawListen  `yaml:"listen"`
	Access *rawAccess `yaml:"access"`
	Limit  *rawLimit  `yaml:"limit"`
	Log    rawLog     `yaml:"log"`
}

type rawListen struct {
	Mode                  string    `yaml:"mode"`
	Listen                string    `yaml:"listen"`
	Connect               string    `yaml:"connect"`
	Protocol              string    `yaml:"protocol"`
	HashAlgorithm         string    `yaml:"hash_algorithm"`
	AcceptTime            *int      `yaml:"accept_time"`
	ReplayCacheCapacity   *int      `yaml:"replay_cache_capacity"`
	HandshakeTotalTimeout *duration `yaml:"handshake_total_timeout"`
	HandshakeStepTimeout  *duration `yaml:"handshake_step_timeout"`
	DialTimeout           *duration `yaml:"dial_timeout"`
	IdleTimeout           *duration `yaml:"idle_timeout"`
	Users                 []string  `yaml:"users"`
	UsersFile             string    `yaml:"users_file"`
	TLS                   rawTLS    `yaml:"tls"`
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
		Tunnel: TunnelConfig{
			Listen:                strings.TrimSpace(raw.Listen.Listen),
			Connect:               strings.TrimSpace(raw.Listen.Connect),
			AcceptTime:            DefaultAcceptTime,
			ReplayCacheCapacity:   asp.DefaultReplayCacheCapacity,
			HandshakeTotalTimeout: DefaultHandshakeTotalTimeout,
			HandshakeStepTimeout:  DefaultHandshakeStepTimeout,
			DialTimeout:           DefaultDialTimeout,
			IdleTimeout:           DefaultIdleTimeout,
		},
		Log: LogConfig{
			Level:  DefaultLogLevel,
			Format: DefaultLogFormat,
		},
	}

	if strings.TrimSpace(raw.Listen.Mode) != "" {
		mode, err := ParseMode(raw.Listen.Mode)
		if err != nil {
			return nil, err
		}
		cfg.Mode = mode
	}

	protocol, err := ParseProtocol(raw.Listen.Protocol)
	if err != nil {
		return nil, err
	}
	cfg.Tunnel.Protocol = protocol

	hashAlgorithm, err := ParseHashAlgorithm(raw.Listen.HashAlgorithm)
	if err != nil {
		return nil, err
	}
	cfg.Tunnel.HashAlgorithm = hashAlgorithm

	if raw.Listen.AcceptTime != nil {
		if err := validateAcceptTime(*raw.Listen.AcceptTime); err != nil {
			return nil, err
		}
		cfg.Tunnel.AcceptTime = time.Duration(*raw.Listen.AcceptTime) * time.Second
	}
	if raw.Listen.ReplayCacheCapacity != nil {
		cfg.Tunnel.ReplayCacheCapacity = *raw.Listen.ReplayCacheCapacity
	}
	if raw.Listen.HandshakeTotalTimeout != nil {
		cfg.Tunnel.HandshakeTotalTimeout = raw.Listen.HandshakeTotalTimeout.value()
		if cfg.Tunnel.HandshakeTotalTimeout <= 0 {
			return nil, fmt.Errorf("handshake_total_timeout must be positive")
		}
	}
	if raw.Listen.HandshakeStepTimeout != nil {
		cfg.Tunnel.HandshakeStepTimeout = raw.Listen.HandshakeStepTimeout.value()
		if cfg.Tunnel.HandshakeStepTimeout <= 0 {
			return nil, fmt.Errorf("handshake_step_timeout must be positive")
		}
	}
	if raw.Listen.DialTimeout != nil {
		cfg.Tunnel.DialTimeout = raw.Listen.DialTimeout.value()
		if cfg.Tunnel.DialTimeout <= 0 {
			return nil, fmt.Errorf("dial_timeout must be positive")
		}
	}
	if raw.Listen.IdleTimeout != nil {
		cfg.Tunnel.IdleTimeout = raw.Listen.IdleTimeout.value()
		if cfg.Tunnel.IdleTimeout < 0 {
			return nil, fmt.Errorf("idle_timeout must not be negative")
		}
	}

	users, err := auth.ParseUsers(raw.Listen.Users)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(raw.Listen.UsersFile) != "" {
		usersFile := resolvePath(baseDir, strings.TrimSpace(raw.Listen.UsersFile))
		fileUsers, err := auth.ParseUsersFile(usersFile)
		if err != nil {
			return nil, err
		}
		users, err = auth.Merge(users, fileUsers)
		if err != nil {
			return nil, err
		}
		cfg.Tunnel.UsersFile = usersFile
	} else {
		// 即使没有 users_file，也要检查 users 列表内部的用户名重复。
		users, err = auth.Merge(users)
		if err != nil {
			return nil, err
		}
	}
	cfg.Tunnel.Users = users

	cfg.Tunnel.TLS = TLSConfig{
		CertFile:             resolveOptionalPath(baseDir, raw.Listen.TLS.CertFile),
		KeyFile:              resolveOptionalPath(baseDir, raw.Listen.TLS.KeyFile),
		CAFile:               resolveOptionalPath(baseDir, raw.Listen.TLS.CAFile),
		ServerName:           strings.TrimSpace(raw.Listen.TLS.ServerName),
		InsecureSkipVerify:   raw.Listen.TLS.InsecureSkipVerify,
		SkipServerNameVerify: raw.Listen.TLS.SkipServerNameVerify,
		CertHash:             strings.TrimSpace(raw.Listen.TLS.CertHash),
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

// Validate 校验配置并按 listen.mode 确定运行模式。
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("config is nil")
	}
	if c.Mode == "" {
		return fmt.Errorf("listen.mode is required")
	}
	if err := validateAddress("listen", c.Tunnel.Listen); err != nil {
		return err
	}
	if err := validateAddress("connect", c.Tunnel.Connect); err != nil {
		return err
	}

	switch c.Mode {
	case ModeServer:
		switch c.Tunnel.Protocol {
		case ProtocolTCP, ProtocolASP, ProtocolASPTLS, ProtocolHASP, ProtocolHASPTLS, ProtocolTLS:
		default:
			return fmt.Errorf("protocol %q is not supported in server mode", c.Tunnel.Protocol)
		}
		if protocolRequiresUsers(c.Tunnel.Protocol) {
			if len(c.Tunnel.Users) == 0 {
				return fmt.Errorf("server protocol %q requires at least one user", c.Tunnel.Protocol)
			}
		}
		if c.Tunnel.Protocol == ProtocolTLS {
			if c.Tunnel.TLS.CertFile == "" || c.Tunnel.TLS.KeyFile == "" {
				return fmt.Errorf("server protocol %q requires tls.cert_file and tls.key_file", c.Tunnel.Protocol)
			}
		}
	case ModeClient:
		switch c.Tunnel.Protocol {
		case ProtocolTCP, ProtocolASP, ProtocolASPTLS, ProtocolHASP, ProtocolHASPTLS, ProtocolTLS:
		default:
			return fmt.Errorf("protocol %q is not supported in client mode", c.Tunnel.Protocol)
		}
		if protocolRequiresUsers(c.Tunnel.Protocol) {
			if len(c.Tunnel.Users) != 1 {
				return fmt.Errorf("client protocol %q requires exactly one user", c.Tunnel.Protocol)
			}
		}
		if c.Tunnel.Protocol == ProtocolTLS {
			normalized, err := normalizeClientCertHash(c.Tunnel.TLS.CertHash)
			if err != nil {
				return fmt.Errorf("tls.cert_hash: %w", err)
			}
			c.Tunnel.TLS.CertHash = normalized
			// 跳主机名校验时仍必须有链校验或指纹校验，避免退化为完全不校验身份。
			if c.Tunnel.TLS.SkipServerNameVerify && c.Tunnel.TLS.CAFile == "" && c.Tunnel.TLS.CertHash == "" {
				return fmt.Errorf("tls.skip_server_name_verify requires tls.ca_file or tls.cert_hash")
			}
			// 两个开关语义冲突：一个要求验链，一个要求完全跳过 PKI。
			if c.Tunnel.TLS.SkipServerNameVerify && c.Tunnel.TLS.InsecureSkipVerify {
				return fmt.Errorf("tls.skip_server_name_verify conflicts with tls.insecure_skip_verify")
			}
		}
	default:
		return fmt.Errorf("invalid mode %q", c.Mode)
	}

	switch c.Tunnel.HashAlgorithm {
	case HashBLAKE2b256, HashBLAKE2b384, HashBLAKE2b512, HashSHA256, HashSHA384, HashSHA512, HashSHA3_256, HashSHA3_384, HashSHA3_512:
	default:
		return fmt.Errorf("invalid hash_algorithm %q", c.Tunnel.HashAlgorithm)
	}
	if c.Tunnel.AcceptTime <= 0 {
		return fmt.Errorf("accept_time must be positive")
	}
	if c.Tunnel.AcceptTime > MaxAcceptTime {
		return fmt.Errorf("accept_time must not exceed %d seconds", maxAcceptSeconds())
	}
	if c.Tunnel.HandshakeTotalTimeout <= 0 {
		return fmt.Errorf("handshake_total_timeout must be positive")
	}
	if c.Tunnel.HandshakeStepTimeout <= 0 {
		return fmt.Errorf("handshake_step_timeout must be positive")
	}
	if c.Tunnel.DialTimeout <= 0 {
		return fmt.Errorf("dial_timeout must be positive")
	}
	if c.Tunnel.IdleTimeout < 0 {
		return fmt.Errorf("idle_timeout must not be negative")
	}
	if c.Mode == ModeServer {
		if c.accessErr != nil {
			return c.accessErr
		}
		if err := validateAccessConfig(c.Access); err != nil {
			return err
		}
		if err := validateLimitConfig(c.Limit); err != nil {
			return err
		}
		if protocolUsesReplayCache(c.Tunnel.Protocol) && c.Tunnel.ReplayCacheCapacity <= 0 {
			return fmt.Errorf("replay_cache_capacity must be positive")
		}
	}
	if err := validateLog(c.Log); err != nil {
		return err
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

// validateAcceptTime 校验 accept_time 的秒数范围。
// 上限保证秒数换算成 time.Duration 时不会回绕。
func validateAcceptTime(seconds int) error {
	if seconds <= 0 {
		return fmt.Errorf("accept_time must be positive")
	}
	if seconds > maxAcceptSeconds() {
		return fmt.Errorf("accept_time must not exceed %d seconds", maxAcceptSeconds())
	}
	return nil
}

// maxAcceptSeconds 返回 accept_time 允许的最大秒数。
func maxAcceptSeconds() int {
	return int(MaxAcceptTime / time.Second)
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
