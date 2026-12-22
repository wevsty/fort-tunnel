package upstreamproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/net/proxy"

	"fort-tunnel/internal/tunnel"
)

const (
	protocolHTTP   = "http"
	protocolHTTPS  = "https"
	protocolSOCKS5 = "socks5"
)

// socks5DialerFactory 便于测试注入 SOCKS5 构造错误。
var socks5DialerFactory = proxy.SOCKS5

// Options 配置客户端前置代理拨号器。
type Options struct {
	Protocol           string
	Address            string
	Username           string
	Password           string
	CAFile             string
	InsecureSkipVerify bool
	BaseDialer         tunnel.ConnDialer
	Timeout            time.Duration
	Logger             *slog.Logger
}

// Dialer 通过 HTTP CONNECT 或 SOCKS5 代理建立到上游目标地址的连接。
type Dialer struct {
	protocol      string
	address       string
	authorization string
	tlsConfig     *tls.Config
	baseDialer    tunnel.ConnDialer
	timeout       time.Duration
	socksDialer   proxy.ContextDialer
}

var _ tunnel.ConnDialer = (*Dialer)(nil)

// NewDialer 创建并校验前置代理拨号器。
func NewDialer(options Options) (*Dialer, error) {
	options.Protocol = strings.ToLower(strings.TrimSpace(options.Protocol))
	if options.Protocol == "" {
		return nil, fmt.Errorf("proxy protocol is required")
	}
	if options.Address == "" {
		return nil, fmt.Errorf("proxy address is required")
	}
	if options.Timeout <= 0 {
		return nil, fmt.Errorf("proxy timeout must be positive")
	}
	if options.BaseDialer == nil {
		return nil, fmt.Errorf("proxy base dialer is nil")
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	switch options.Protocol {
	case protocolHTTP, protocolHTTPS, protocolSOCKS5:
	default:
		return nil, fmt.Errorf("unknown proxy protocol %q", options.Protocol)
	}
	if (options.Username == "") != (options.Password == "") {
		return nil, fmt.Errorf("proxy username and password must be set together")
	}
	if options.Protocol == protocolSOCKS5 && (len(options.Username) > 255 || len(options.Password) > 255) {
		return nil, fmt.Errorf("proxy username and password must not exceed 255 bytes for socks5")
	}

	dialer := &Dialer{
		protocol:   options.Protocol,
		address:    options.Address,
		baseDialer: options.BaseDialer,
		timeout:    options.Timeout,
	}

	if options.Protocol == protocolHTTPS {
		tlsConfig, err := buildTLSConfig(options, options.Logger)
		if err != nil {
			return nil, err
		}
		dialer.tlsConfig = tlsConfig
	}
	if options.Protocol == protocolSOCKS5 {
		var auth *proxy.Auth
		if options.Username != "" {
			auth = &proxy.Auth{User: options.Username, Password: options.Password}
		}
		socksDialer, err := socks5DialerFactory("tcp", options.Address, auth, forwardDialer{dialer: options.BaseDialer})
		if err != nil {
			return nil, fmt.Errorf("create socks5 proxy dialer: %w", err)
		}
		contextDialer, ok := socksDialer.(proxy.ContextDialer)
		if !ok {
			return nil, fmt.Errorf("socks5 proxy dialer does not support context")
		}
		dialer.socksDialer = contextDialer
	}
	if options.Protocol != protocolSOCKS5 && options.Username != "" {
		token := base64.StdEncoding.EncodeToString([]byte(options.Username + ":" + options.Password))
		dialer.authorization = "Basic " + token
	}
	return dialer, nil
}

// buildTLSConfig 构造 HTTPS 代理的 TLS 1.3 客户端配置。
func buildTLSConfig(options Options, logger *slog.Logger) (*tls.Config, error) {
	host, _, err := net.SplitHostPort(options.Address)
	if err != nil {
		return nil, fmt.Errorf("parse proxy address %q: %w", options.Address, err)
	}
	if host == "" {
		return nil, fmt.Errorf("proxy address %q requires a host", options.Address)
	}
	config := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: host,
		NextProtos: []string{"http/1.1"},
	}
	if options.CAFile != "" {
		pemData, err := os.ReadFile(options.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read proxy TLS CA file %q: %w", options.CAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("proxy TLS CA file %q contains no valid certificates", options.CAFile)
		}
		config.RootCAs = pool
	}
	if options.InsecureSkipVerify {
		// #nosec G402 -- 用户显式配置 proxy.tls.insecure_skip_verify，构造时已输出启动告警。
		config.InsecureSkipVerify = true
		logger.Warn("proxy TLS certificate verification disabled", "proxy", options.Address)
	}
	return config, nil
}

// DialContext 通过代理建立到目标地址的 TCP 连接。
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if d.protocol == protocolSOCKS5 {
		return d.dialSOCKS5(ctx, network, address)
	}
	return d.dialHTTP(ctx, address)
}

// dialSOCKS5 通过 SOCKS5 代理建立到目标地址的连接。
func (d *Dialer) dialSOCKS5(ctx context.Context, network, address string) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	conn, err := d.socksDialer.DialContext(dialCtx, network, address)
	if err != nil {
		return nil, fmt.Errorf("socks5 proxy %q: %w", d.address, err)
	}
	return conn, nil
}

// dialHTTP 通过 HTTP/HTTPS CONNECT 代理建立到目标地址的连接。
func (d *Dialer) dialHTTP(ctx context.Context, target string) (net.Conn, error) {
	if _, _, err := net.SplitHostPort(target); err != nil {
		return nil, fmt.Errorf("invalid proxy target %q: %w", target, err)
	}
	dialCtx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	conn, err := d.baseDialer.DialContext(dialCtx, "tcp", d.address)
	if err != nil {
		return nil, fmt.Errorf("dial proxy %q: %w", d.address, err)
	}
	if d.tlsConfig != nil {
		tlsConn := tls.Client(conn, d.tlsConfig)
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = tlsConn.Close()
			return nil, fmt.Errorf("proxy TLS handshake with %q: %w", d.address, err)
		}
		conn = tlsConn
	}

	stop := context.AfterFunc(dialCtx, func() {
		_ = conn.Close()
	})
	defer stop()

	deadline, _ := dialCtx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("set proxy handshake deadline: %w", err)
	}

	request := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target, Host: target},
		Host:   target,
		Header: make(http.Header),
	}
	if d.authorization != "" {
		request.Header.Set("Proxy-Authorization", d.authorization)
	}
	if err := request.Write(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("send proxy CONNECT request: %w", err)
	}

	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read proxy CONNECT response: %w", err)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy CONNECT failed with status %d", response.StatusCode)
	}
	stop()
	if err := dialCtx.Err(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy handshake canceled: %w", err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("clear proxy handshake deadline: %w", err)
	}
	return &bufferedConn{Conn: conn, reader: reader}, nil
}

// forwardDialer 适配 tunnel.ConnDialer 到 golang.org/x/net/proxy.Dialer。
type forwardDialer struct {
	dialer tunnel.ConnDialer
}

// Dial 实现 proxy.Dialer 接口。
func (f forwardDialer) Dial(network, address string) (net.Conn, error) {
	return f.DialContext(context.Background(), network, address)
}

// DialContext 使用底层拨号器并在 ctx 控制下连接代理。
func (f forwardDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f.dialer.DialContext(ctx, network, address)
}

// bufferedConn 在返回连接后保留代理响应读取器中可能已缓冲的隧道数据。
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

// Read 优先读取缓冲数据，耗尽后回退到底层连接。
func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.reader != nil {
		if c.reader.Buffered() > 0 {
			return c.reader.Read(p)
		}
		c.reader = nil
	}
	return c.Conn.Read(p)
}
