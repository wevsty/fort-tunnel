// Package hasptls 组合 HASP 认证与 TLS 1.3 身份升级。
package hasptls

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"time"

	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/hasp"
	"fort-tunnel/internal/identity"
	"fort-tunnel/internal/tlsupgrade"
	"fort-tunnel/internal/tunnel"
)

// ProtocolTag 是 HASPTLS v3 证书派生的域分离标签。
const ProtocolTag = "HASPTLS-v3"

// protocolName 是日志和错误信息中使用的协议名。
const protocolName = "hasptls"

// ServerOptions 配置 HASPTLS 服务端。
type ServerOptions struct {
	Authenticator         *hasp.Authenticator
	Spec                  hashspec.Spec
	HandshakeTotalTimeout time.Duration
	Logger                *slog.Logger
}

// Server 先执行 HASP 认证，再执行 TLS 1.3 双向握手。
type Server struct {
	inner *tlsupgrade.Server
}

// NewServer 创建 HASPTLS 服务端握手器。
func NewServer(options ServerOptions) (*Server, error) {
	if options.Authenticator == nil {
		return nil, fmt.Errorf("HASP authenticator is nil")
	}
	inner, err := tlsupgrade.NewServer(tlsupgrade.ServerOptions{
		Authenticator:         options.Authenticator,
		Spec:                  options.Spec,
		ProtocolTag:           ProtocolTag,
		Protocol:              protocolName,
		CertificateIdentity:   tlsupgrade.CertificateIdentityUserName,
		HandshakeTotalTimeout: options.HandshakeTotalTimeout,
		Logger:                options.Logger,
	})
	if err != nil {
		return nil, err
	}
	return &Server{inner: inner}, nil
}

// Handshake 执行 HASP 认证与 TLS 1.3 双向握手，返回加密连接。
func (s *Server) Handshake(ctx context.Context, conn net.Conn) (net.Conn, error) {
	return s.inner.Handshake(ctx, conn)
}

// ClientOptions 配置 HASPTLS 客户端。
type ClientOptions struct {
	BaseDialer            tunnel.ConnDialer
	Spec                  hashspec.Spec
	Identity              identity.Identity
	HandshakeTotalTimeout time.Duration
}

// Client 在 HASP 认证之上执行 TLS 1.3 双向认证，满足 tunnel.ConnDialer。
type Client struct {
	inner *tlsupgrade.Client
}

// NewClient 创建 HASPTLS 客户端。
func NewClient(options ClientOptions) (*Client, error) {
	inner, err := tlsupgrade.NewClient(tlsupgrade.ClientOptions{
		BaseDialer:            options.BaseDialer,
		Spec:                  options.Spec,
		ProtocolTag:           ProtocolTag,
		Protocol:              protocolName,
		CertificateIdentity:   tlsupgrade.CertificateIdentityUserName,
		Identity:              options.Identity,
		HandshakeTotalTimeout: options.HandshakeTotalTimeout,
	})
	if err != nil {
		return nil, err
	}
	return &Client{inner: inner}, nil
}

// DialContext 先完成底层 HASP 拨号，再执行 TLS 握手并返回加密连接。
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return c.inner.DialContext(ctx, network, address)
}
