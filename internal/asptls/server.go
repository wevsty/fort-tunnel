package asptls

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"fort-tunnel/internal/asp"
)

// ServerOptions 配置 ASPTLS 服务端。
type ServerOptions struct {
	Authenticator *asp.Authenticator
	Spec          asp.HashSpec
	AuthTimeout   time.Duration
	Logger        *slog.Logger
}

// Server 先执行 ASP 认证，再执行 TLS 1.3 双向握手。
type Server struct {
	authenticator *asp.Authenticator
	spec          asp.HashSpec
	authTimeout   time.Duration
	logger        *slog.Logger

	mu      sync.Mutex
	configs map[uint64]*tls.Config
}

// NewServer 创建 ASPTLS 服务端握手器。
func NewServer(options ServerOptions) (*Server, error) {
	if options.Authenticator == nil {
		return nil, fmt.Errorf("ASP authenticator is nil")
	}
	if options.Spec.New == nil || options.Spec.Size < asp.AuthHashSize {
		return nil, fmt.Errorf("invalid hash spec")
	}
	if options.AuthTimeout <= 0 {
		return nil, fmt.Errorf("auth timeout must be positive")
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}

	return &Server{
		authenticator: options.Authenticator,
		spec:          options.Spec,
		authTimeout:   options.AuthTimeout,
		logger:        options.Logger,
		configs:       make(map[uint64]*tls.Config),
	}, nil
}

// Handshake 执行 ASP 认证与 TLS 1.3 双向握手，返回加密连接。
func (s *Server) Handshake(ctx context.Context, conn net.Conn) (net.Conn, error) {
	if conn == nil {
		return nil, fmt.Errorf("connection is nil")
	}

	deadline := time.Now().Add(s.authTimeout)
	handshakeCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	rawConn, identity, err := s.authenticator.HandshakeIdentity(handshakeCtx, conn)
	if err != nil {
		return nil, err
	}

	config, err := s.configFor(identity)
	if err != nil {
		return nil, err
	}

	if err := rawConn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set ASPTLS handshake deadline: %w", err)
	}

	tlsConn := tls.Server(rawConn, config)
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		if ctx.Err() == nil {
			logTLSHandshakeFailure(ctx, s.logger, "asptls", rawConn, err)
		}
		return nil, fmt.Errorf("asptls server handshake: %w", err)
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("clear ASPTLS handshake deadline: %w", err)
	}

	s.logger.DebugContext(ctx, "asptls handshake success",
		"user", identity.Name,
		"remote_ip", remoteIP(rawConn.RemoteAddr()),
		"protocol", "asptls",
	)
	return tlsConn, nil
}

// configFor 按 USER_ID 缓存用户证书与双向认证配置。
func (s *Server) configFor(identity asp.Identity) (*tls.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if config, ok := s.configs[identity.UserID]; ok {
		return config, nil
	}

	credentials, err := BuildCredentials(s.spec, identity)
	if err != nil {
		return nil, err
	}
	config := serverTLSConfig(credentials)
	s.configs[identity.UserID] = config
	return config, nil
}
