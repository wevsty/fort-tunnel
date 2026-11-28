package asptls

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"fort-tunnel/internal/asp"
	"fort-tunnel/internal/tunnel"
)

// ClientOptions 配置 ASPTLS 客户端。
type ClientOptions struct {
	BaseDialer  tunnel.ConnDialer
	Spec        asp.HashSpec
	Identity    asp.Identity
	AuthTimeout time.Duration
}

// Client 在 ASP 认证之上执行 TLS 1.3 双向认证，满足 tunnel.ConnDialer。
type Client struct {
	baseDialer  tunnel.ConnDialer
	config      *tls.Config
	authTimeout time.Duration
}

// NewClient 创建 ASPTLS 客户端。
func NewClient(options ClientOptions) (*Client, error) {
	if options.BaseDialer == nil {
		return nil, fmt.Errorf("base dialer is nil")
	}
	if options.AuthTimeout <= 0 {
		return nil, fmt.Errorf("auth timeout must be positive")
	}

	credentials, err := BuildCredentials(options.Spec, options.Identity)
	if err != nil {
		return nil, err
	}
	return &Client{
		baseDialer:  options.BaseDialer,
		config:      clientTLSConfig(credentials),
		authTimeout: options.AuthTimeout,
	}, nil
}

// DialContext 先完成底层 ASP 拨号，再执行 TLS 握手并返回加密连接。
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := c.baseDialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, fmt.Errorf("asptls dial %q: %w", address, err)
	}

	deadline := time.Now().Add(c.authTimeout)
	handshakeCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("set ASPTLS handshake deadline: %w", err)
	}

	tlsConn := tls.Client(conn, c.config)
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("asptls client handshake with %q: %w", address, err)
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("clear ASPTLS handshake deadline: %w", err)
	}
	return tlsConn, nil
}
