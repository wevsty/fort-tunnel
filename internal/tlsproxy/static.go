package tlsproxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"time"
)

// StaticServerOptions 配置透明 TLS 代理服务端。
type StaticServerOptions struct {
	CertFile              string
	KeyFile               string
	HandshakeTotalTimeout time.Duration
	Logger                *slog.Logger
}

// StaticServer 使用配置中的证书终止 TLS，把明文交给后端。
type StaticServer struct {
	config                *tls.Config
	HandshakeTotalTimeout time.Duration
	logger                *slog.Logger
}

// NewStaticServer 加载证书并创建透明 TLS 握手器。
func NewStaticServer(options StaticServerOptions) (*StaticServer, error) {
	if options.CertFile == "" || options.KeyFile == "" {
		return nil, fmt.Errorf("TLS certificate and key are required")
	}
	if options.HandshakeTotalTimeout <= 0 {
		return nil, fmt.Errorf("handshake total timeout must be positive")
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}

	certificate, err := tls.LoadX509KeyPair(options.CertFile, options.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate: %w", err)
	}

	return &StaticServer{
		config: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{certificate},
		},
		HandshakeTotalTimeout: options.HandshakeTotalTimeout,
		logger:                options.Logger,
	}, nil
}

// Handshake 完成透明 TLS 握手并返回解密后的连接。
func (s *StaticServer) Handshake(ctx context.Context, conn net.Conn) (net.Conn, error) {
	if conn == nil {
		return nil, fmt.Errorf("connection is nil")
	}

	deadline := time.Now().Add(s.HandshakeTotalTimeout)
	handshakeCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set TLS handshake deadline: %w", err)
	}

	tlsConn := tls.Server(conn, s.config)
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		if ctx.Err() == nil {
			logTLSHandshakeFailure(ctx, s.logger, "tls", conn, err)
		}
		return nil, fmt.Errorf("transparent TLS handshake: %w", err)
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("clear TLS handshake deadline: %w", err)
	}
	return tlsConn, nil
}
