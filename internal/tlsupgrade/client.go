package tlsupgrade

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/identity"
	"fort-tunnel/internal/tlsidentity"
	"fort-tunnel/internal/tunnel"
)

// ClientOptions 配置认证后的 TLS 1.3 升级客户端。
type ClientOptions struct {
	BaseDialer            tunnel.ConnDialer
	Spec                  hashspec.Spec
	ProtocolTag           string
	Protocol              string
	CertificateIdentity   CertificateIdentity
	Identity              identity.Identity
	HandshakeTotalTimeout time.Duration
}

// Client 在底层已认证拨号之上执行 TLS 1.3 双向认证。
type Client struct {
	baseDialer            tunnel.ConnDialer
	config                *tls.Config
	protocol              string
	HandshakeTotalTimeout time.Duration
}

// NewClient 创建认证后的 TLS 升级客户端。
func NewClient(options ClientOptions) (*Client, error) {
	if options.BaseDialer == nil {
		return nil, fmt.Errorf("base dialer is nil")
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

	credentials, err := buildCredentials(
		options.Spec,
		options.ProtocolTag,
		options.CertificateIdentity,
		options.Identity,
	)
	if err != nil {
		return nil, err
	}
	return &Client{
		baseDialer:            options.BaseDialer,
		config:                tlsidentity.ClientConfig(credentials),
		protocol:              options.Protocol,
		HandshakeTotalTimeout: options.HandshakeTotalTimeout,
	}, nil
}

// DialContext 先完成底层认证拨号，再执行 TLS 握手并返回加密连接。
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := c.baseDialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, fmt.Errorf("%s dial %q: %w", c.protocol, address, err)
	}

	deadline := time.Now().Add(c.HandshakeTotalTimeout)
	handshakeCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("set %s handshake deadline: %w", c.protocol, err)
	}

	tlsConn := tls.Client(conn, c.config)
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("%s client handshake with %q: %w", c.protocol, address, err)
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("clear %s handshake deadline: %w", c.protocol, err)
	}
	return tlsConn, nil
}
