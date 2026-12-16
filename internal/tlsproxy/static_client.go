package tlsproxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"fort-tunnel/internal/tunnel"
)

// StaticClientOptions 配置透明 TLS 客户端。
type StaticClientOptions struct {
	BaseDialer            tunnel.ConnDialer
	CAFile                string
	ServerName            string
	InsecureSkipVerify    bool
	SkipServerNameVerify  bool
	CertHash              string
	HandshakeTotalTimeout time.Duration
	Logger                *slog.Logger
}

// StaticClient 连接透明 TLS 服务端，并把解密后的连接交给转发层。
type StaticClient struct {
	baseDialer            tunnel.ConnDialer
	config                *tls.Config
	HandshakeTotalTimeout time.Duration
}

var _ tunnel.ConnDialer = (*StaticClient)(nil)

// NewStaticClient 创建透明 TLS 客户端。
func NewStaticClient(options StaticClientOptions) (*StaticClient, error) {
	if options.HandshakeTotalTimeout <= 0 {
		return nil, fmt.Errorf("handshake total timeout must be positive")
	}
	if options.BaseDialer == nil {
		options.BaseDialer = &net.Dialer{}
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}

	config := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: strings.TrimSpace(options.ServerName),
	}

	if options.CAFile != "" {
		pemData, err := os.ReadFile(options.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read TLS CA file %q: %w", options.CAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("TLS CA file %q contains no valid certificates", options.CAFile)
		}
		config.RootCAs = pool
	}

	pin, err := parseCertificateHash(options.CertHash)
	if err != nil {
		return nil, fmt.Errorf("invalid tls.cert_hash: %w", err)
	}
	// 跳主机名校验必须保留链校验或指纹校验，否则等于关闭全部证书校验。
	if options.SkipServerNameVerify && options.CAFile == "" && len(pin) == 0 {
		return nil, fmt.Errorf("skip server name verification requires a CA file or certificate hash")
	}
	// 两个开关语义冲突：一个要求验链，一个要求完全跳过 PKI。
	if options.SkipServerNameVerify && options.InsecureSkipVerify {
		return nil, fmt.Errorf("skip server name verification conflicts with insecure skip verify")
	}

	verifiers := make([]func(tls.ConnectionState) error, 0, 2)
	if len(pin) > 0 {
		verifiers = append(verifiers, verifyCertificateHash(pin))
	}
	// 显式跳过主机名时仍用 ca_file 校验证书链，只把 DNSName 留空。
	if options.SkipServerNameVerify && options.CAFile != "" {
		verifiers = append(verifiers, verifyCertificateChain(config.RootCAs))
	}
	if len(verifiers) > 0 {
		config.VerifyConnection = func(state tls.ConnectionState) error {
			for _, verify := range verifiers {
				if err := verify(state); err != nil {
					return err
				}
			}
			return nil
		}
	}

	switch {
	// 跳过主机名只在内部关闭默认校验，链校验由 VerifyConnection 完成。
	case options.SkipServerNameVerify && options.CAFile != "":
		// #nosec G402 -- 仅跳过主机名校验，证书链仍由 VerifyConnection 校验。
		config.InsecureSkipVerify = true
	// 只配置指纹而没有 CA 时，使用仅指纹校验；不再依赖系统根证书和主机名。
	case len(pin) > 0 && options.CAFile == "":
		// #nosec G402 -- 仅配置证书指纹时使用指纹校验，不依赖系统根和主机名。
		config.InsecureSkipVerify = true
	default:
		// #nosec G402 -- 用户显式配置 insecure_skip_verify，构造时已输出启动告警。
		config.InsecureSkipVerify = options.InsecureSkipVerify
	}

	if options.SkipServerNameVerify && options.CAFile != "" {
		fields := []any{"ca_file", options.CAFile}
		if config.ServerName != "" {
			fields = append(fields, "server_name", config.ServerName)
		}
		options.Logger.Warn("TLS hostname verification disabled; certificate chain is still verified", fields...)
	} else if config.InsecureSkipVerify {
		fields := make([]any, 0, 2)
		if config.ServerName != "" {
			fields = append(fields, "server_name", config.ServerName)
		}
		if len(pin) > 0 {
			options.Logger.Warn("TLS PKI verification disabled; using certificate hash pin", fields...)
		} else {
			options.Logger.Warn("TLS certificate verification disabled", fields...)
		}
	}

	return &StaticClient{
		baseDialer:            options.BaseDialer,
		config:                config,
		HandshakeTotalTimeout: options.HandshakeTotalTimeout,
	}, nil
}

// DialContext 拨号并完成 TLS 1.3 客户端握手。
func (c *StaticClient) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := c.baseDialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, fmt.Errorf("dial %q: %w", address, err)
	}

	config := c.config
	if config.ServerName == "" {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			host = address
		}
		clone := config.Clone()
		clone.ServerName = host
		config = clone
	}

	deadline := time.Now().Add(c.HandshakeTotalTimeout)
	handshakeCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("set TLS handshake deadline: %w", err)
	}

	tlsConn := tls.Client(conn, config)
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("transparent TLS client handshake with %q: %w", address, err)
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("clear TLS handshake deadline: %w", err)
	}
	return tlsConn, nil
}

// verifyCertificateHash 返回固定叶证书 SHA-256 指纹的校验函数。
func verifyCertificateHash(pin []byte) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return fmt.Errorf("peer did not provide a certificate")
		}
		sum := sha256.Sum256(state.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
			return fmt.Errorf("peer certificate hash mismatch")
		}
		return nil
	}
}

// verifyCertificateChain 只校验证书链，跳过主机名校验。
func verifyCertificateChain(roots *x509.CertPool) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return fmt.Errorf("peer did not provide a certificate")
		}
		opts := x509.VerifyOptions{
			Roots:         roots,
			Intermediates: x509.NewCertPool(),
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		for _, cert := range state.PeerCertificates[1:] {
			opts.Intermediates.AddCert(cert)
		}
		if _, err := state.PeerCertificates[0].Verify(opts); err != nil {
			return fmt.Errorf("verify peer certificate chain: %w", err)
		}
		return nil
	}
}

// parseCertificateHash 解析 SHA-256 证书指纹。
// 支持纯十六进制、带冒号的分组格式，以及可选的 sha256: 前缀。
func parseCertificateHash(value string) ([]byte, error) {
	normalized := strings.ToLower(strings.TrimSpace(value))
	if normalized == "" {
		return nil, nil
	}
	normalized = strings.TrimPrefix(normalized, "sha256:")
	normalized = strings.ReplaceAll(normalized, ":", "")
	decoded, err := hex.DecodeString(normalized)
	if err != nil {
		return nil, fmt.Errorf("invalid hexadecimal fingerprint")
	}
	if len(decoded) != sha256.Size {
		return nil, fmt.Errorf("SHA-256 fingerprint must be %d bytes", sha256.Size)
	}
	return decoded, nil
}
