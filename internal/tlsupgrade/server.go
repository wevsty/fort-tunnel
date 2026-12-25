package tlsupgrade

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/identity"
	"fort-tunnel/internal/netutil"
	"fort-tunnel/internal/tlsidentity"
)

// IdentityAuthenticator 在完成认证握手的同时返回用户身份。
type IdentityAuthenticator interface {
	HandshakeIdentity(ctx context.Context, conn net.Conn) (net.Conn, identity.Identity, error)
}

// ServerOptions 配置认证后的 TLS 1.3 升级服务端。
type ServerOptions struct {
	Authenticator         IdentityAuthenticator
	Spec                  hashspec.Spec
	ProtocolTag           string
	Protocol              string
	CertificateIdentity   CertificateIdentity
	HandshakeTotalTimeout time.Duration
	Logger                *slog.Logger
}

// Server 先完成身份认证，再按用户派生证书执行 TLS 1.3 双向握手。
type Server struct {
	authenticator         IdentityAuthenticator
	spec                  hashspec.Spec
	protocolTag           string
	protocol              string
	certificateIdentity   CertificateIdentity
	HandshakeTotalTimeout time.Duration
	logger                *slog.Logger

	mu      sync.Mutex
	configs map[string]*tls.Config
}

// NewServer 创建认证后的 TLS 升级服务端。
func NewServer(options ServerOptions) (*Server, error) {
	if options.Authenticator == nil {
		return nil, fmt.Errorf("identity authenticator is nil")
	}
	if !options.Spec.Valid() {
		return nil, fmt.Errorf("invalid hash spec")
	}
	if options.ProtocolTag == "" {
		return nil, fmt.Errorf("protocol tag is empty")
	}
	if options.Protocol == "" {
		return nil, fmt.Errorf("protocol is empty")
	}
	if err := validateCertificateIdentity(options.CertificateIdentity); err != nil {
		return nil, err
	}
	if options.HandshakeTotalTimeout <= 0 {
		return nil, fmt.Errorf("handshake total timeout must be positive")
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}

	return &Server{
		authenticator:         options.Authenticator,
		spec:                  options.Spec,
		protocolTag:           options.ProtocolTag,
		protocol:              options.Protocol,
		certificateIdentity:   options.CertificateIdentity,
		HandshakeTotalTimeout: options.HandshakeTotalTimeout,
		logger:                options.Logger,
		configs:               make(map[string]*tls.Config),
	}, nil
}

// Handshake 执行身份认证与 TLS 1.3 双向握手，返回加密连接。
func (s *Server) Handshake(ctx context.Context, conn net.Conn) (net.Conn, error) {
	if conn == nil {
		return nil, fmt.Errorf("connection is nil")
	}

	deadline := time.Now().Add(s.HandshakeTotalTimeout)
	handshakeCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	rawConn, user, err := s.authenticator.HandshakeIdentity(handshakeCtx, conn)
	if err != nil {
		return nil, err
	}

	config, err := s.configFor(user)
	if err != nil {
		return nil, err
	}

	if err := rawConn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set %s handshake deadline: %w", s.protocol, err)
	}

	tlsConn := tls.Server(rawConn, config)
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		if ctx.Err() == nil {
			logTLSHandshakeFailure(ctx, s.logger, s.protocol, rawConn, err)
		}
		return nil, fmt.Errorf("%s server handshake: %w", s.protocol, err)
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("clear %s handshake deadline: %w", s.protocol, err)
	}

	s.logger.DebugContext(ctx, s.protocol+" handshake success",
		"user", user.Name,
		"remote_ip", netutil.RemoteIP(rawConn.RemoteAddr()),
		"protocol", s.protocol,
	)
	return tlsConn, nil
}

// configFor 按用户身份与主密钥缓存证书与双向认证配置。
func (s *Server) configFor(user identity.Identity) (*tls.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := certificateCacheKey(s.certificateIdentity, user)
	if config, ok := s.configs[key]; ok {
		return config, nil
	}

	credentials, err := buildCredentials(s.spec, s.protocolTag, s.certificateIdentity, user)
	if err != nil {
		return nil, err
	}
	config := tlsidentity.ServerConfig(credentials)
	s.configs[key] = config
	return config, nil
}
