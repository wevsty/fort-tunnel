package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/spf13/cobra"

	"fort-tunnel/internal/access"
	"fort-tunnel/internal/asp"
	"fort-tunnel/internal/asptls"
	"fort-tunnel/internal/auth"
	"fort-tunnel/internal/config"
	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/hasp"
	"fort-tunnel/internal/hasptls"
	"fort-tunnel/internal/identity"
	"fort-tunnel/internal/limit"
	"fort-tunnel/internal/logging"
	"fort-tunnel/internal/tlsproxy"
	"fort-tunnel/internal/tunnel"
	"fort-tunnel/internal/version"
)

// minSecretBytes 是启动时触发弱密钥警告的最小长度。
const minSecretBytes = 32

// 构造器变量便于测试注入失败路径，同时保留 fail-closed 的错误处理。
var (
	newASPTLSServer  = asptls.NewServer
	newASPTLSClient  = asptls.NewClient
	newHASPTLSServer = hasptls.NewServer
	newHASPTLSClient = hasptls.NewClient
)

// rootCmd 是程序入口；run 子命令负责启动隧道。
var rootCmd = &cobra.Command{
	Use:   "fort-tunnel",
	Short: "Provide a secure tunnel for applications",
	Long: `This program is used to create a secure network channel,
providing encryption or additional authentication.

The role is determined by listen.mode in the configuration file.

Example:

fort-tunnel run --config "/etc/fort-tunnel/config.yaml"
fort-tunnel rand --base64 32
fort-tunnel --version
`,
	SilenceUsage:  true,
	SilenceErrors: true,
}

// Execute 执行根命令并返回进程退出码。
func Execute() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := rootCmd.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func init() {
	rootCmd.CompletionOptions.DisableDefaultCmd = true
	rootCmd.Version = version.String()
	rootCmd.SetVersionTemplate("fort-tunnel {{.Version}}\n")
}

// listenFunc 与 serveFunc 抽象网络入口，便于测试注入失败路径。
type listenFunc func(ctx context.Context, address string) (tunnel.ConnListener, error)
type serveFunc func(ctx context.Context, options tunnel.ServeOptions) error

func run(ctx context.Context) error {
	return runWith(ctx, tunnel.Listen, tunnel.Serve)
}

func runWith(ctx context.Context, listen listenFunc, serve serveFunc) error {
	if configPath == "" {
		return fmt.Errorf("--config is required")
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	logger, err := logging.New(cfg.Log.Level, cfg.Log.Format, debug)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	mode := cfg.Mode

	logger.InfoContext(ctx, "configuration loaded",
		"mode", string(mode),
		"listen", cfg.Tunnel.Listen,
		"connect", cfg.Tunnel.Connect,
		"protocol", string(cfg.Tunnel.Protocol),
		"hash_algorithm", string(cfg.Tunnel.HashAlgorithm),
		"users", len(cfg.Tunnel.Users),
	)
	if cfg.Tunnel.Protocol == config.ProtocolTCP {
		logger.WarnContext(ctx, "tcp protocol provides no authentication or encryption")
	}
	if protocolUsesUsers(cfg.Tunnel.Protocol) {
		warnWeakSecrets(ctx, cfg.Tunnel.Users, logger)
	}
	if mode == config.ModeServer && (cfg.Tunnel.Protocol == config.ProtocolASP || cfg.Tunnel.Protocol == config.ProtocolASPTLS) {
		warnReplayCacheCapacity(ctx, cfg.Tunnel.ReplayCacheCapacity, logger)
	}

	dialer, handshaker, err := buildConnectors(cfg, mode, logger)
	if err != nil {
		return err
	}

	// 全部密钥派生完成后丢弃原始 PSK 引用，并主动回收一次。
	// GC 只释放内存，不会清零底层字节，属于 best-effort 加固。
	auth.DropSecrets(cfg.Tunnel.Users)
	cfg.Tunnel.Users = nil
	runtime.GC()

	var guard tunnel.AdmissionController
	if mode == config.ModeServer {
		guard, err = buildGuard(ctx, cfg, logger)
		if err != nil {
			return err
		}
	}

	listener, err := listen(ctx, cfg.Tunnel.Listen)
	if err != nil {
		return err
	}

	logger.InfoContext(ctx, "tunnel started",
		"mode", string(mode),
		"listen", listener.Addr().String(),
		"connect", cfg.Tunnel.Connect,
		"protocol", string(cfg.Tunnel.Protocol),
	)

	if err := serve(ctx, tunnel.ServeOptions{
		Listener:               listener,
		Dialer:                 dialer,
		Target:                 cfg.Tunnel.Connect,
		IdleTimeout:            cfg.Tunnel.IdleTimeout,
		Handshaker:             handshaker,
		Guard:                  guard,
		HandshakeFailureReason: handshakeFailureReason(cfg.Tunnel.Protocol),
		Logger:                 logger,
	}); err != nil {
		return fmt.Errorf("serve %s: %w", mode, err)
	}

	logger.InfoContext(ctx, "tunnel stopped", "mode", string(mode))
	return nil
}

// buildConnectors 按协议组装客户端拨号器和服务端握手器。
func buildConnectors(cfg *config.Config, mode config.Mode, logger *slog.Logger) (tunnel.ConnDialer, tunnel.ConnHandshaker, error) {
	switch cfg.Tunnel.Protocol {
	case config.ProtocolTCP:
		return tunnel.TCPDialer{Timeout: cfg.Tunnel.DialTimeout}, nil, nil

	case config.ProtocolASP:
		spec, err := hashspec.New(string(cfg.Tunnel.HashAlgorithm))
		if err != nil {
			return nil, nil, err
		}
		if mode == config.ModeServer {
			authenticator, err := buildASPAuthenticator(cfg, spec, "asp", logger)
			if err != nil {
				return nil, nil, err
			}
			return tunnel.TCPDialer{Timeout: cfg.Tunnel.DialTimeout}, authenticator, nil
		}
		if len(cfg.Tunnel.Users) != 1 {
			return nil, nil, fmt.Errorf("client asp requires exactly one user")
		}
		user, err := identity.New(spec, cfg.Tunnel.Users[0])
		if err != nil {
			return nil, nil, err
		}
		dialer, err := asp.NewDialer(asp.DialerOptions{
			BaseDialer:            &net.Dialer{Timeout: cfg.Tunnel.DialTimeout},
			Hash:                  spec,
			Identity:              user,
			HandshakeTotalTimeout: cfg.Tunnel.HandshakeTotalTimeout,
		})
		if err != nil {
			return nil, nil, err
		}
		return dialer, nil, nil

	case config.ProtocolASPTLS:
		spec, err := hashspec.New(string(cfg.Tunnel.HashAlgorithm))
		if err != nil {
			return nil, nil, err
		}
		if mode == config.ModeServer {
			authenticator, err := buildASPAuthenticator(cfg, spec, "asptls", logger)
			if err != nil {
				return nil, nil, err
			}
			server, err := newASPTLSServer(asptls.ServerOptions{
				Authenticator:         authenticator,
				Spec:                  spec,
				HandshakeTotalTimeout: cfg.Tunnel.HandshakeTotalTimeout,
				Logger:                logger,
			})
			if err != nil {
				return nil, nil, err
			}
			return tunnel.TCPDialer{Timeout: cfg.Tunnel.DialTimeout}, server, nil
		}
		if len(cfg.Tunnel.Users) != 1 {
			return nil, nil, fmt.Errorf("client asptls requires exactly one user")
		}
		user, err := identity.New(spec, cfg.Tunnel.Users[0])
		if err != nil {
			return nil, nil, err
		}
		aspDialer, err := asp.NewDialer(asp.DialerOptions{
			BaseDialer:            &net.Dialer{Timeout: cfg.Tunnel.DialTimeout},
			Hash:                  spec,
			Identity:              user,
			HandshakeTotalTimeout: cfg.Tunnel.HandshakeTotalTimeout,
		})
		if err != nil {
			return nil, nil, err
		}
		client, err := newASPTLSClient(asptls.ClientOptions{
			BaseDialer:            aspDialer,
			Spec:                  spec,
			Identity:              user,
			HandshakeTotalTimeout: cfg.Tunnel.HandshakeTotalTimeout,
		})
		if err != nil {
			return nil, nil, err
		}
		return client, nil, nil

	case config.ProtocolHASP:
		spec, err := hashspec.New(string(cfg.Tunnel.HashAlgorithm))
		if err != nil {
			return nil, nil, err
		}
		if mode == config.ModeServer {
			authenticator, err := buildHASPAuthenticator(cfg, spec, "hasp", logger)
			if err != nil {
				return nil, nil, err
			}
			return tunnel.TCPDialer{Timeout: cfg.Tunnel.DialTimeout}, authenticator, nil
		}
		if len(cfg.Tunnel.Users) != 1 {
			return nil, nil, fmt.Errorf("client hasp requires exactly one user")
		}
		user, err := identity.New(spec, cfg.Tunnel.Users[0])
		if err != nil {
			return nil, nil, err
		}
		dialer, err := hasp.NewDialer(hasp.DialerOptions{
			BaseDialer:            &net.Dialer{Timeout: cfg.Tunnel.DialTimeout},
			Hash:                  spec,
			Identity:              user,
			HandshakeTotalTimeout: cfg.Tunnel.HandshakeTotalTimeout,
			StepTimeout:           cfg.Tunnel.HandshakeStepTimeout,
		})
		if err != nil {
			return nil, nil, err
		}
		return dialer, nil, nil

	case config.ProtocolHASPTLS:
		spec, err := hashspec.New(string(cfg.Tunnel.HashAlgorithm))
		if err != nil {
			return nil, nil, err
		}
		if mode == config.ModeServer {
			authenticator, err := buildHASPAuthenticator(cfg, spec, "hasptls", logger)
			if err != nil {
				return nil, nil, err
			}
			server, err := newHASPTLSServer(hasptls.ServerOptions{
				Authenticator:         authenticator,
				Spec:                  spec,
				HandshakeTotalTimeout: cfg.Tunnel.HandshakeTotalTimeout,
				Logger:                logger,
			})
			if err != nil {
				return nil, nil, err
			}
			return tunnel.TCPDialer{Timeout: cfg.Tunnel.DialTimeout}, server, nil
		}
		if len(cfg.Tunnel.Users) != 1 {
			return nil, nil, fmt.Errorf("client hasptls requires exactly one user")
		}
		user, err := identity.New(spec, cfg.Tunnel.Users[0])
		if err != nil {
			return nil, nil, err
		}
		haspDialer, err := hasp.NewDialer(hasp.DialerOptions{
			BaseDialer:            &net.Dialer{Timeout: cfg.Tunnel.DialTimeout},
			Hash:                  spec,
			Identity:              user,
			HandshakeTotalTimeout: cfg.Tunnel.HandshakeTotalTimeout,
			StepTimeout:           cfg.Tunnel.HandshakeStepTimeout,
		})
		if err != nil {
			return nil, nil, err
		}
		client, err := newHASPTLSClient(hasptls.ClientOptions{
			BaseDialer:            haspDialer,
			Spec:                  spec,
			Identity:              user,
			HandshakeTotalTimeout: cfg.Tunnel.HandshakeTotalTimeout,
		})
		if err != nil {
			return nil, nil, err
		}
		return client, nil, nil

	case config.ProtocolTLS:
		if mode == config.ModeServer {
			server, err := tlsproxy.NewStaticServer(tlsproxy.StaticServerOptions{
				CertFile:              cfg.Tunnel.TLS.CertFile,
				KeyFile:               cfg.Tunnel.TLS.KeyFile,
				HandshakeTotalTimeout: cfg.Tunnel.HandshakeTotalTimeout,
				Logger:                logger,
			})
			if err != nil {
				return nil, nil, err
			}
			return tunnel.TCPDialer{Timeout: cfg.Tunnel.DialTimeout}, server, nil
		}
		client, err := tlsproxy.NewStaticClient(tlsproxy.StaticClientOptions{
			BaseDialer:            &net.Dialer{Timeout: cfg.Tunnel.DialTimeout},
			CAFile:                cfg.Tunnel.TLS.CAFile,
			ServerName:            cfg.Tunnel.TLS.ServerName,
			InsecureSkipVerify:    cfg.Tunnel.TLS.InsecureSkipVerify,
			SkipServerNameVerify:  cfg.Tunnel.TLS.SkipServerNameVerify,
			CertHash:              cfg.Tunnel.TLS.CertHash,
			HandshakeTotalTimeout: cfg.Tunnel.HandshakeTotalTimeout,
			Logger:                logger,
		})
		if err != nil {
			return nil, nil, err
		}
		return client, nil, nil

	default:
		return nil, nil, fmt.Errorf("protocol %q is not implemented yet", cfg.Tunnel.Protocol)
	}
}

// buildASPAuthenticator 组装服务端 ASP 认证器。
func buildASPAuthenticator(cfg *config.Config, spec hashspec.Spec, protocol string, logger *slog.Logger) (*asp.Authenticator, error) {
	registry, err := identity.NewRegistry(spec, cfg.Tunnel.Users)
	if err != nil {
		return nil, err
	}
	return asp.NewAuthenticator(asp.AuthenticatorOptions{
		Hash:                  spec,
		Registry:              registry,
		Protocol:              protocol,
		AcceptTime:            cfg.Tunnel.AcceptTime,
		Capacity:              cfg.Tunnel.ReplayCacheCapacity,
		HandshakeTotalTimeout: cfg.Tunnel.HandshakeTotalTimeout,
		Logger:                logger,
	})
}

// buildHASPAuthenticator 组装服务端 HASP 认证器。
func buildHASPAuthenticator(cfg *config.Config, spec hashspec.Spec, protocol string, logger *slog.Logger) (*hasp.Authenticator, error) {
	registry, err := identity.NewRegistry(spec, cfg.Tunnel.Users)
	if err != nil {
		return nil, err
	}
	return hasp.NewAuthenticator(hasp.AuthenticatorOptions{
		Hash:                  spec,
		Registry:              registry,
		Protocol:              protocol,
		HandshakeTotalTimeout: cfg.Tunnel.HandshakeTotalTimeout,
		StepTimeout:           cfg.Tunnel.HandshakeStepTimeout,
		Logger:                logger,
	})
}

// buildGuard 构建服务端准入控制器，并启动黑名单重载与状态清理。
func buildGuard(ctx context.Context, cfg *config.Config, logger *slog.Logger) (tunnel.AdmissionController, error) {
	options := limit.Options{
		MaxConnections:             cfg.Limit.MaxConnections,
		MaxPendingAuth:             cfg.Limit.MaxPendingAuth,
		MaxConnectionsPerIP:        cfg.Limit.MaxConnectionsPerIP,
		MaxNewConnectionsPerSecond: cfg.Limit.MaxNewConnectionsPerSecond,
		NewConnectionBurst:         cfg.Limit.NewConnectionBurst,
		DynamicBlock: limit.DynamicBlockOptions{
			MaxFailures: cfg.Limit.DynamicBlock.MaxFailures,
			Window:      cfg.Limit.DynamicBlock.Window,
			Duration:    cfg.Limit.DynamicBlock.Duration,
		},
		IPv4PrefixLen:   cfg.Limit.IPv4PrefixLen,
		IPv6PrefixLen:   cfg.Limit.IPv6PrefixLen,
		MaxTrackedIPs:   cfg.Limit.MaxTrackedIPs,
		StateTTL:        cfg.Limit.StateTTL,
		CleanupInterval: cfg.Limit.CleanupInterval,
		Logger:          logger,
	}

	if len(cfg.Access.Whitelist) > 0 {
		options.Whitelist = access.NewMatcher(cfg.Access.Whitelist)
	}
	if cfg.Access.BlacklistFile != "" {
		blacklist, err := access.LoadBlacklist(cfg.Access.BlacklistFile, logger)
		if err != nil {
			return nil, err
		}
		options.Blacklist = blacklist
		go blacklist.Run(ctx, cfg.Access.ReloadInterval, logger)
	}

	guard, err := limit.New(options)
	if err != nil {
		return nil, err
	}
	go guard.Run(ctx)
	return guard, nil
}

// handshakeFailureReason 返回动态拉黑日志使用的握手失败原因。
func handshakeFailureReason(protocol config.Protocol) string {
	switch protocol {
	case config.ProtocolASP:
		return "asp_authentication_failure"
	case config.ProtocolASPTLS:
		return "asptls_handshake_failure"
	case config.ProtocolHASP:
		return "hasp_authentication_failure"
	case config.ProtocolHASPTLS:
		return "hasptls_handshake_failure"
	case config.ProtocolTLS:
		return "tls_handshake_failure"
	default:
		return ""
	}
}

// protocolUsesUsers 报告协议是否要求用户配置。
func protocolUsesUsers(protocol config.Protocol) bool {
	switch protocol {
	case config.ProtocolASP, config.ProtocolASPTLS, config.ProtocolHASP, config.ProtocolHASPTLS:
		return true
	default:
		return false
	}
}

// warnReplayCacheCapacity 在重放缓存预计占用超过预算时输出启动警告。
// 只警告不拒绝启动：容量属于运维取舍，过小的容量会提前淘汰 salt，缩短重放防护窗口。
func warnReplayCacheCapacity(ctx context.Context, capacity int, logger *slog.Logger) {
	estimate := asp.ReplayCacheMemoryEstimate(capacity)
	if estimate <= asp.ReplayCacheMemoryBudget {
		return
	}
	logger.WarnContext(ctx, "replay cache capacity exceeds memory budget",
		"capacity", capacity,
		"estimated_bytes", estimate,
		"budget_bytes", asp.ReplayCacheMemoryBudget,
	)
}

// warnWeakSecrets 对过短的预共享密钥发出启动警告。
func warnWeakSecrets(ctx context.Context, users []auth.User, logger *slog.Logger) {
	for _, user := range users {
		if len(user.Secret) < minSecretBytes {
			logger.WarnContext(ctx, "user secret is shorter than recommended",
				"user", user.Name,
				"min_bytes", minSecretBytes,
			)
		}
	}
}
