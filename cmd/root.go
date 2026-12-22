package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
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
	"fort-tunnel/internal/upstreamproxy"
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

The role of each listener is determined by its mode field in the configuration file.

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

// preparedListener 保存单个监听条目预构建完成的连接器与日志器。
type preparedListener struct {
	dialer     tunnel.ConnDialer
	handshaker tunnel.ConnHandshaker
	logger     *slog.Logger
}

// serveResult 是单个监听条目结束时的索引与错误。
type serveResult struct {
	index int
	err   error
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
	if cfg.CombinedListen {
		logger.WarnContext(ctx, "both listen and listens are configured; merging them into one listener list")
	}

	prepared := make([]preparedListener, 0, len(cfg.Listens))
	hasServer := false
	for i := range cfg.Listens {
		listener := &cfg.Listens[i]
		tunnelLogger := logger.With(
			"tunnel", listener.Name,
			"mode", string(listener.Mode),
			"listen", listener.Listen,
		)
		tunnelLogger.InfoContext(ctx, "configuration loaded",
			"connect", listener.Connect,
			"protocol", string(listener.Protocol),
			"hash_algorithm", string(listener.HashAlgorithm),
			"users", len(listener.Users),
		)
		if listener.Protocol == config.ProtocolTCP {
			tunnelLogger.WarnContext(ctx, "tcp protocol provides no authentication or encryption")
		}
		if protocolUsesUsers(listener.Protocol) {
			warnWeakSecrets(ctx, listener.Users, tunnelLogger)
		}
		if listener.Mode == config.ModeServer {
			hasServer = true
			if listener.Protocol == config.ProtocolASP || listener.Protocol == config.ProtocolASPTLS {
				warnReplayCacheCapacity(ctx, listener.ReplayCacheCapacity, tunnelLogger)
			}
		}
		if listener.Mode == config.ModeClient && isWildcardListenAddress(listener.Listen) {
			tunnelLogger.WarnContext(ctx, "client tunnel listens on a wildcard address")
		}

		dialer, handshaker, err := buildConnectors(listener, tunnelLogger)
		if err != nil {
			return fmt.Errorf("tunnel %q: %w", listener.Name, err)
		}
		prepared = append(prepared, preparedListener{
			dialer:     dialer,
			handshaker: handshaker,
			logger:     tunnelLogger,
		})
	}

	// 全部密钥派生完成后丢弃原始 PSK 引用，并主动回收一次。
	// GC 只释放内存，不会清零底层字节，属于 best-effort 加固。
	for i := range cfg.Listens {
		auth.DropSecrets(cfg.Listens[i].Users)
		cfg.Listens[i].Users = nil
	}
	runtime.GC()

	var guard tunnel.AdmissionController
	if hasServer {
		guard, err = buildGuard(ctx, cfg, logger)
		if err != nil {
			return err
		}
	}

	opened := make([]tunnel.ConnListener, 0, len(prepared))
	for i := range prepared {
		listener, err := listen(ctx, cfg.Listens[i].Listen)
		if err != nil {
			for _, openedListener := range opened {
				_ = openedListener.Close()
			}
			return fmt.Errorf("listen tunnel %q: %w", cfg.Listens[i].Name, err)
		}
		opened = append(opened, listener)
	}

	for i := range prepared {
		prepared[i].logger.InfoContext(ctx, "tunnel started",
			"addr", opened[i].Addr().String(),
			"connect", cfg.Listens[i].Connect,
			"protocol", string(cfg.Listens[i].Protocol),
		)
	}

	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan serveResult, len(prepared))
	for i := range prepared {
		i := i
		listenerCfg := &cfg.Listens[i]
		listenerGuard := tunnel.AdmissionController(nil)
		if listenerCfg.Mode == config.ModeServer {
			listenerGuard = guard
		}
		go func() {
			err := serve(serveCtx, tunnel.ServeOptions{
				Listener:               opened[i],
				Dialer:                 prepared[i].dialer,
				Target:                 listenerCfg.Connect,
				IdleTimeout:            listenerCfg.IdleTimeout,
				Handshaker:             prepared[i].handshaker,
				Guard:                  listenerGuard,
				HandshakeFailureReason: handshakeFailureReason(listenerCfg.Protocol),
				Logger:                 prepared[i].logger,
			})
			results <- serveResult{index: i, err: err}
		}()
	}

	var firstErr error
	firstDone := false
	for range prepared {
		result := <-results
		if !firstDone {
			firstDone = true
			cancel()
		}
		if result.err != nil && firstErr == nil {
			listenerCfg := &cfg.Listens[result.index]
			firstErr = fmt.Errorf("serve %s tunnel %q: %w", listenerCfg.Mode, listenerCfg.Name, result.err)
		}
	}
	if firstErr != nil {
		return firstErr
	}

	for i := range prepared {
		prepared[i].logger.InfoContext(ctx, "tunnel stopped")
	}
	return nil
}

// isWildcardListenAddress 报告监听地址是否绑定所有本地接口。
func isWildcardListenAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	if host == "" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Unmap().IsUnspecified()
}

// buildClientBaseDialer 构建客户端基础拨号器，启用代理时通过前置代理连接上游。
func buildClientBaseDialer(listener *config.ListenerConfig, logger *slog.Logger) (tunnel.ConnDialer, error) {
	baseDialer := tunnel.TCPDialer{Timeout: listener.DialTimeout}
	if listener.Proxy.Protocol == "" {
		return baseDialer, nil
	}
	dialer, err := upstreamproxy.NewDialer(upstreamproxy.Options{
		Protocol:           string(listener.Proxy.Protocol),
		Address:            listener.Proxy.Address,
		Username:           listener.Proxy.Username,
		Password:           listener.Proxy.Password,
		CAFile:             listener.Proxy.TLS.CAFile,
		InsecureSkipVerify: listener.Proxy.TLS.InsecureSkipVerify,
		BaseDialer:         baseDialer,
		Timeout:            listener.DialTimeout,
		Logger:             logger,
	})
	if err != nil {
		return nil, err
	}
	return dialer, nil
}

// buildConnectors 按协议组装客户端拨号器和服务端握手器。
func buildConnectors(listener *config.ListenerConfig, logger *slog.Logger) (tunnel.ConnDialer, tunnel.ConnHandshaker, error) {
	mode := listener.Mode
	var (
		baseDialer tunnel.ConnDialer
		err        error
	)
	if mode == config.ModeClient {
		baseDialer, err = buildClientBaseDialer(listener, logger)
		if err != nil {
			return nil, nil, err
		}
	}
	switch listener.Protocol {
	case config.ProtocolTCP:
		if mode == config.ModeClient {
			return baseDialer, nil, nil
		}
		return tunnel.TCPDialer{Timeout: listener.DialTimeout}, nil, nil

	case config.ProtocolASP:
		spec, err := hashspec.New(string(listener.HashAlgorithm))
		if err != nil {
			return nil, nil, err
		}
		if mode == config.ModeServer {
			authenticator, err := buildASPAuthenticator(listener, spec, "asp", logger)
			if err != nil {
				return nil, nil, err
			}
			return tunnel.TCPDialer{Timeout: listener.DialTimeout}, authenticator, nil
		}
		if len(listener.Users) != 1 {
			return nil, nil, fmt.Errorf("client asp requires exactly one user")
		}
		user, err := identity.New(spec, listener.Users[0])
		if err != nil {
			return nil, nil, err
		}
		dialer, err := asp.NewDialer(asp.DialerOptions{
			BaseDialer:            baseDialer,
			Hash:                  spec,
			Identity:              user,
			HandshakeTotalTimeout: listener.HandshakeTotalTimeout,
		})
		if err != nil {
			return nil, nil, err
		}
		return dialer, nil, nil

	case config.ProtocolASPTLS:
		spec, err := hashspec.New(string(listener.HashAlgorithm))
		if err != nil {
			return nil, nil, err
		}
		if mode == config.ModeServer {
			authenticator, err := buildASPAuthenticator(listener, spec, "asptls", logger)
			if err != nil {
				return nil, nil, err
			}
			server, err := newASPTLSServer(asptls.ServerOptions{
				Authenticator:         authenticator,
				Spec:                  spec,
				HandshakeTotalTimeout: listener.HandshakeTotalTimeout,
				Logger:                logger,
			})
			if err != nil {
				return nil, nil, err
			}
			return tunnel.TCPDialer{Timeout: listener.DialTimeout}, server, nil
		}
		if len(listener.Users) != 1 {
			return nil, nil, fmt.Errorf("client asptls requires exactly one user")
		}
		user, err := identity.New(spec, listener.Users[0])
		if err != nil {
			return nil, nil, err
		}
		aspDialer, err := asp.NewDialer(asp.DialerOptions{
			BaseDialer:            baseDialer,
			Hash:                  spec,
			Identity:              user,
			HandshakeTotalTimeout: listener.HandshakeTotalTimeout,
		})
		if err != nil {
			return nil, nil, err
		}
		client, err := newASPTLSClient(asptls.ClientOptions{
			BaseDialer:            aspDialer,
			Spec:                  spec,
			Identity:              user,
			HandshakeTotalTimeout: listener.HandshakeTotalTimeout,
		})
		if err != nil {
			return nil, nil, err
		}
		return client, nil, nil

	case config.ProtocolHASP:
		spec, err := hashspec.New(string(listener.HashAlgorithm))
		if err != nil {
			return nil, nil, err
		}
		if mode == config.ModeServer {
			authenticator, err := buildHASPAuthenticator(listener, spec, "hasp", logger)
			if err != nil {
				return nil, nil, err
			}
			return tunnel.TCPDialer{Timeout: listener.DialTimeout}, authenticator, nil
		}
		if len(listener.Users) != 1 {
			return nil, nil, fmt.Errorf("client hasp requires exactly one user")
		}
		user, err := identity.New(spec, listener.Users[0])
		if err != nil {
			return nil, nil, err
		}
		dialer, err := hasp.NewDialer(hasp.DialerOptions{
			BaseDialer:            baseDialer,
			Hash:                  spec,
			Identity:              user,
			HandshakeTotalTimeout: listener.HandshakeTotalTimeout,
			StepTimeout:           listener.HandshakeStepTimeout,
		})
		if err != nil {
			return nil, nil, err
		}
		return dialer, nil, nil

	case config.ProtocolHASPTLS:
		spec, err := hashspec.New(string(listener.HashAlgorithm))
		if err != nil {
			return nil, nil, err
		}
		if mode == config.ModeServer {
			authenticator, err := buildHASPAuthenticator(listener, spec, "hasptls", logger)
			if err != nil {
				return nil, nil, err
			}
			server, err := newHASPTLSServer(hasptls.ServerOptions{
				Authenticator:         authenticator,
				Spec:                  spec,
				HandshakeTotalTimeout: listener.HandshakeTotalTimeout,
				Logger:                logger,
			})
			if err != nil {
				return nil, nil, err
			}
			return tunnel.TCPDialer{Timeout: listener.DialTimeout}, server, nil
		}
		if len(listener.Users) != 1 {
			return nil, nil, fmt.Errorf("client hasptls requires exactly one user")
		}
		user, err := identity.New(spec, listener.Users[0])
		if err != nil {
			return nil, nil, err
		}
		haspDialer, err := hasp.NewDialer(hasp.DialerOptions{
			BaseDialer:            baseDialer,
			Hash:                  spec,
			Identity:              user,
			HandshakeTotalTimeout: listener.HandshakeTotalTimeout,
			StepTimeout:           listener.HandshakeStepTimeout,
		})
		if err != nil {
			return nil, nil, err
		}
		client, err := newHASPTLSClient(hasptls.ClientOptions{
			BaseDialer:            haspDialer,
			Spec:                  spec,
			Identity:              user,
			HandshakeTotalTimeout: listener.HandshakeTotalTimeout,
		})
		if err != nil {
			return nil, nil, err
		}
		return client, nil, nil

	case config.ProtocolTLS:
		if mode == config.ModeServer {
			server, err := tlsproxy.NewStaticServer(tlsproxy.StaticServerOptions{
				CertFile:              listener.TLS.CertFile,
				KeyFile:               listener.TLS.KeyFile,
				HandshakeTotalTimeout: listener.HandshakeTotalTimeout,
				Logger:                logger,
			})
			if err != nil {
				return nil, nil, err
			}
			return tunnel.TCPDialer{Timeout: listener.DialTimeout}, server, nil
		}
		client, err := tlsproxy.NewStaticClient(tlsproxy.StaticClientOptions{
			BaseDialer:            baseDialer,
			CAFile:                listener.TLS.CAFile,
			ServerName:            listener.TLS.ServerName,
			InsecureSkipVerify:    listener.TLS.InsecureSkipVerify,
			SkipServerNameVerify:  listener.TLS.SkipServerNameVerify,
			CertHash:              listener.TLS.CertHash,
			HandshakeTotalTimeout: listener.HandshakeTotalTimeout,
			Logger:                logger,
		})
		if err != nil {
			return nil, nil, err
		}
		return client, nil, nil

	default:
		return nil, nil, fmt.Errorf("protocol %q is not implemented yet", listener.Protocol)
	}
}

// buildASPAuthenticator 组装服务端 ASP 认证器。
func buildASPAuthenticator(listener *config.ListenerConfig, spec hashspec.Spec, protocol string, logger *slog.Logger) (*asp.Authenticator, error) {
	registry, err := identity.NewRegistry(spec, listener.Users)
	if err != nil {
		return nil, err
	}
	return asp.NewAuthenticator(asp.AuthenticatorOptions{
		Hash:                  spec,
		Registry:              registry,
		Protocol:              protocol,
		AllowedTimeOffset:     listener.AllowedTimeOffset,
		Capacity:              listener.ReplayCacheCapacity,
		HandshakeTotalTimeout: listener.HandshakeTotalTimeout,
		Logger:                logger,
	})
}

// buildHASPAuthenticator 组装服务端 HASP 认证器。
func buildHASPAuthenticator(listener *config.ListenerConfig, spec hashspec.Spec, protocol string, logger *slog.Logger) (*hasp.Authenticator, error) {
	registry, err := identity.NewRegistry(spec, listener.Users)
	if err != nil {
		return nil, err
	}
	return hasp.NewAuthenticator(hasp.AuthenticatorOptions{
		Hash:                  spec,
		Registry:              registry,
		Protocol:              protocol,
		HandshakeTotalTimeout: listener.HandshakeTotalTimeout,
		StepTimeout:           listener.HandshakeStepTimeout,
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
