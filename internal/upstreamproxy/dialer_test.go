package upstreamproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	xproxy "golang.org/x/net/proxy"

	"fort-tunnel/internal/tunnel"
)

// scriptedConn 是用于精确控制 I/O 与错误的测试连接。
type scriptedConn struct {
	mu               sync.Mutex
	readBuf          bytes.Buffer
	writeBuf         bytes.Buffer
	readErr          error
	writeErr         error
	closeCount       int
	deadlineCalls    int
	setDeadlineErrAt int
	onRead           func()
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	hook := c.onRead
	c.onRead = nil
	c.mu.Unlock()
	if hook != nil {
		hook()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(p)
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	return 0, io.EOF
}

func (c *scriptedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.writeBuf.Write(p)
}

func (c *scriptedConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeCount++
	return nil
}

func (c *scriptedConn) LocalAddr() net.Addr  { return testAddr("local") }
func (c *scriptedConn) RemoteAddr() net.Addr { return testAddr("remote") }

func (c *scriptedConn) SetDeadline(time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadlineCalls++
	if c.setDeadlineErrAt == c.deadlineCalls {
		return errors.New("deadline error")
	}
	return nil
}

func (c *scriptedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptedConn) SetWriteDeadline(time.Time) error { return nil }

func (c *scriptedConn) appendRead(data string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readBuf.WriteString(data)
}

func (c *scriptedConn) written() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.writeBuf.Bytes()...)
}

type testAddr string

func (a testAddr) Network() string { return "tcp" }
func (a testAddr) String() string  { return string(a) }

// fakeDialer 是返回固定连接或错误的测试拨号器。
type fakeDialer struct {
	mu         sync.Mutex
	conn       net.Conn
	err        error
	gotNetwork string
	gotAddress string
}

func (d *fakeDialer) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.gotNetwork = network
	d.gotAddress = address
	if d.err != nil {
		return nil, d.err
	}
	return d.conn, nil
}

// TestNewDialerValidation 检查构造器参数、凭据与 TLS 配置错误。
func TestNewDialerValidation(t *testing.T) {
	base := &fakeDialer{conn: &scriptedConn{}}
	valid := Options{
		Protocol:   protocolHTTP,
		Address:    "127.0.0.1:8080",
		BaseDialer: base,
		Timeout:    time.Second,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	cases := []struct {
		name   string
		mutate func(*Options)
	}{
		{"empty protocol", func(o *Options) { o.Protocol = "" }},
		{"empty address", func(o *Options) { o.Address = "" }},
		{"zero timeout", func(o *Options) { o.Timeout = 0 }},
		{"nil base dialer", func(o *Options) { o.BaseDialer = nil }},
		{"unknown protocol", func(o *Options) { o.Protocol = "ftp" }},
		{"username without password", func(o *Options) { o.Username = "user" }},
		{"password without username", func(o *Options) { o.Password = "pass" }},
		{"socks5 username too long", func(o *Options) {
			o.Protocol = protocolSOCKS5
			o.Username = strings.Repeat("u", 256)
			o.Password = "p"
		}},
		{"socks5 password too long", func(o *Options) {
			o.Protocol = protocolSOCKS5
			o.Username = "u"
			o.Password = strings.Repeat("p", 256)
		}},
		{"https invalid address", func(o *Options) {
			o.Protocol = protocolHTTPS
			o.Address = "bad"
		}},
		{"https without host", func(o *Options) {
			o.Protocol = protocolHTTPS
			o.Address = ":8443"
		}},
		{"https missing ca file", func(o *Options) {
			o.Protocol = protocolHTTPS
			o.CAFile = filepath.Join(t.TempDir(), "missing.pem")
		}},
		{"https invalid ca file", func(o *Options) {
			o.Protocol = protocolHTTPS
			o.CAFile = filepath.Join(t.TempDir(), "bad.pem")
			if err := os.WriteFile(o.CAFile, []byte("not a certificate"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := valid
			tc.mutate(&options)
			if _, err := NewDialer(options); err == nil {
				t.Fatal("expected NewDialer error")
			}
		})
	}

	// 未显式提供 logger 时回退到默认日志器。
	noLogger := valid
	noLogger.Logger = nil
	if _, err := NewDialer(noLogger); err != nil {
		t.Fatalf("NewDialer with nil logger returned error: %v", err)
	}

	// 代理协议名大小写与首尾空白不敏感。
	normalized := valid
	normalized.Protocol = " HTTP "
	if _, err := NewDialer(normalized); err != nil {
		t.Fatalf("NewDialer with uppercase protocol returned error: %v", err)
	}

	// 显式检查 Basic 凭据编码与 HTTPS TLS 配置。
	withAuth := valid
	withAuth.Username = "user"
	withAuth.Password = "pass:word"
	dialer, err := NewDialer(withAuth)
	if err != nil {
		t.Fatalf("NewDialer authorization returned error: %v", err)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass:word"))
	if dialer.authorization != wantAuth {
		t.Fatalf("authorization = %q, want %q", dialer.authorization, wantAuth)
	}

	certFile := writeTestCertificate(t)
	var logs bytes.Buffer
	httpsOptions := valid
	httpsOptions.Protocol = protocolHTTPS
	httpsOptions.Address = "proxy.example:8443"
	httpsOptions.CAFile = certFile
	httpsOptions.InsecureSkipVerify = true
	httpsOptions.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	httpsDialer, err := NewDialer(httpsOptions)
	if err != nil {
		t.Fatalf("NewDialer https returned error: %v", err)
	}
	if httpsDialer.tlsConfig == nil || httpsDialer.tlsConfig.ServerName != "proxy.example" {
		t.Fatalf("unexpected TLS config: %#v", httpsDialer.tlsConfig)
	}
	if httpsDialer.tlsConfig.MinVersion != tls.VersionTLS13 || len(httpsDialer.tlsConfig.NextProtos) != 1 || httpsDialer.tlsConfig.NextProtos[0] != "http/1.1" {
		t.Fatalf("unexpected TLS config: %#v", httpsDialer.tlsConfig)
	}
	if !httpsDialer.tlsConfig.InsecureSkipVerify || httpsDialer.tlsConfig.RootCAs == nil {
		t.Fatalf("unexpected TLS verification config: %#v", httpsDialer.tlsConfig)
	}
	if !strings.Contains(logs.String(), "proxy TLS certificate verification disabled") {
		t.Fatalf("missing insecure warning: %s", logs.String())
	}

	// SOCKS5 无认证与带认证配置均可构造成功。
	for _, credentials := range [][2]string{{"", ""}, {"user", "pass"}} {
		socksOptions := valid
		socksOptions.Protocol = protocolSOCKS5
		socksOptions.Username = credentials[0]
		socksOptions.Password = credentials[1]
		if _, err := NewDialer(socksOptions); err != nil {
			t.Fatalf("NewDialer socks5(%q) returned error: %v", credentials[0], err)
		}
	}
}

// dialOnly 只实现 proxy.Dialer，用于覆盖类型断言失败分支。
type dialOnly struct{}

func (dialOnly) Dial(string, string) (net.Conn, error) { return nil, errors.New("not used") }

// TestSocks5FactoryErrors 检查 SOCKS5 构造器错误与非 ContextDialer 分支。
func TestSocks5FactoryErrors(t *testing.T) {
	original := socks5DialerFactory
	t.Cleanup(func() { socks5DialerFactory = original })

	base := &fakeDialer{conn: &scriptedConn{}}
	options := Options{
		Protocol:   protocolSOCKS5,
		Address:    "127.0.0.1:1080",
		BaseDialer: base,
		Timeout:    time.Second,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	factoryErr := errors.New("factory failed")
	socks5DialerFactory = func(string, string, *xproxy.Auth, xproxy.Dialer) (xproxy.Dialer, error) {
		return nil, factoryErr
	}
	if _, err := NewDialer(options); !errors.Is(err, factoryErr) {
		t.Fatalf("error = %v, want factory error", err)
	}

	socks5DialerFactory = func(string, string, *xproxy.Auth, xproxy.Dialer) (xproxy.Dialer, error) {
		return dialOnly{}, nil
	}
	if _, err := NewDialer(options); err == nil {
		t.Fatal("expected context dialer error")
	}
}

// TestHTTPConnectSuccessAndBufferedData 检查 HTTP CONNECT 认证、目标地址与缓冲数据保留。
func TestHTTPConnectSuccessAndBufferedData(t *testing.T) {
	conn := &scriptedConn{}
	conn.appendRead("HTTP/1.1 200 Connection Established\r\n\r\nhello")
	base := &fakeDialer{conn: conn}
	dialer, err := NewDialer(Options{
		Protocol:   protocolHTTP,
		Address:    "proxy.example:8080",
		Username:   "user",
		Password:   "pass:word",
		BaseDialer: base,
		Timeout:    time.Second,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}
	got, err := dialer.DialContext(context.Background(), "tcp", "target.example:2200")
	if err != nil {
		t.Fatalf("DialContext returned error: %v", err)
	}
	if base.gotNetwork != "tcp" || base.gotAddress != "proxy.example:8080" {
		t.Fatalf("base dial = %q %q", base.gotNetwork, base.gotAddress)
	}

	request, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(conn.written())))
	if err != nil {
		t.Fatalf("parse CONNECT request: %v", err)
	}
	if request.Method != http.MethodConnect || request.RequestURI != "target.example:2200" || request.Host != "target.example:2200" {
		t.Fatalf("unexpected CONNECT request: method=%q uri=%q host=%q", request.Method, request.RequestURI, request.Host)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass:word"))
	if request.Header.Get("Proxy-Authorization") != wantAuth {
		t.Fatalf("Proxy-Authorization = %q, want %q", request.Header.Get("Proxy-Authorization"), wantAuth)
	}

	buffer := make([]byte, 5)
	if _, err := io.ReadFull(got, buffer); err != nil || string(buffer) != "hello" {
		t.Fatalf("first read = %q, %v", buffer, err)
	}
	conn.appendRead("world")
	if _, err := io.ReadFull(got, buffer); err != nil || string(buffer) != "world" {
		t.Fatalf("second read = %q, %v", buffer, err)
	}
	conn.appendRead("again")
	if _, err := io.ReadFull(got, buffer); err != nil || string(buffer) != "again" {
		t.Fatalf("third read = %q, %v", buffer, err)
	}
	if err := got.Close(); err != nil {
		t.Fatalf("Close returned error: %v", err)
	}
}

// TestHTTPConnectNoAuth 检查无凭据时不发送 Proxy-Authorization 头。
func TestHTTPConnectNoAuth(t *testing.T) {
	conn := &scriptedConn{}
	conn.appendRead("HTTP/1.1 200 Connection Established\r\n\r\n")
	base := &fakeDialer{conn: conn}
	dialer, err := NewDialer(Options{
		Protocol:   protocolHTTP,
		Address:    "proxy.example:8080",
		BaseDialer: base,
		Timeout:    time.Second,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}
	got, err := dialer.DialContext(context.Background(), "tcp", "target.example:2200")
	if err != nil {
		t.Fatalf("DialContext returned error: %v", err)
	}
	_ = got.Close()
	request, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(conn.written())))
	if err != nil {
		t.Fatalf("parse CONNECT request: %v", err)
	}
	if request.Header.Get("Proxy-Authorization") != "" {
		t.Fatalf("unexpected Proxy-Authorization: %q", request.Header.Get("Proxy-Authorization"))
	}
}

// TestHTTPConnectErrors 检查 HTTP CONNECT 各错误路径。
func TestHTTPConnectErrors(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	newHTTP := func(base tunnel.ConnDialer) *Dialer {
		t.Helper()
		dialer, err := NewDialer(Options{
			Protocol:   protocolHTTP,
			Address:    "proxy.example:8080",
			BaseDialer: base,
			Timeout:    time.Second,
			Logger:     logger,
		})
		if err != nil {
			t.Fatalf("NewDialer returned error: %v", err)
		}
		return dialer
	}

	// 目标地址非法时在拨号前返回。
	if _, err := newHTTP(&fakeDialer{conn: &scriptedConn{}}).DialContext(context.Background(), "tcp", "bad"); err == nil {
		t.Fatal("expected invalid target error")
	}

	// 底层连接代理失败。
	dialErr := errors.New("dial failed")
	if _, err := newHTTP(&fakeDialer{err: dialErr}).DialContext(context.Background(), "tcp", "target:2200"); !errors.Is(err, dialErr) {
		t.Fatalf("error = %v, want dial error", err)
	}

	// 设置握手 deadline 失败。
	setDeadlineConn := &scriptedConn{setDeadlineErrAt: 1}
	if _, err := newHTTP(&fakeDialer{conn: setDeadlineConn}).DialContext(context.Background(), "tcp", "target:2200"); err == nil {
		t.Fatal("expected set deadline error")
	}

	// 写入 CONNECT 请求失败。
	writeConn := &scriptedConn{writeErr: errors.New("write failed")}
	if _, err := newHTTP(&fakeDialer{conn: writeConn}).DialContext(context.Background(), "tcp", "target:2200"); err == nil {
		t.Fatal("expected write error")
	}

	// 读取 CONNECT 响应失败。
	readConn := &scriptedConn{readErr: errors.New("read failed")}
	if _, err := newHTTP(&fakeDialer{conn: readConn}).DialContext(context.Background(), "tcp", "target:2200"); err == nil {
		t.Fatal("expected read error")
	}

	// 代理返回非 2xx 状态。
	rejectConn := &scriptedConn{}
	rejectConn.appendRead("HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
	if _, err := newHTTP(&fakeDialer{conn: rejectConn}).DialContext(context.Background(), "tcp", "target:2200"); err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("error = %v, want status error", err)
	}

	// 清除握手 deadline 失败。
	clearDeadlineConn := &scriptedConn{setDeadlineErrAt: 2}
	clearDeadlineConn.appendRead("HTTP/1.1 200 Connection Established\r\n\r\n")
	if _, err := newHTTP(&fakeDialer{conn: clearDeadlineConn}).DialContext(context.Background(), "tcp", "target:2200"); err == nil {
		t.Fatal("expected clear deadline error")
	}

	// CONNECT 响应期间上下文被取消。
	cancelConn := &scriptedConn{}
	cancelConn.appendRead("HTTP/1.1 200 Connection Established\r\n\r\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancelConn.onRead = cancel
	if _, err := newHTTP(&fakeDialer{conn: cancelConn}).DialContext(ctx, "tcp", "target:2200"); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context canceled", err)
	}
}

// TestHTTPSProxyDial 检查 HTTPS 代理的 CA 校验、跳过校验与证书校验失败。
func TestHTTPSProxyDial(t *testing.T) {
	certFile := writeTestCertificate(t)
	certificate, err := tls.LoadX509KeyPair(certFile, filepath.Join(filepath.Dir(certFile), "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
	}

	runHTTPProxy := func(t *testing.T, listener net.Listener) <-chan error {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			defer conn.Close()
			request, err := http.ReadRequest(bufio.NewReader(conn))
			if err != nil {
				done <- err
				return
			}
			if request.Method != http.MethodConnect || request.RequestURI != "target.example:2200" {
				done <- errors.New("unexpected CONNECT request")
				return
			}
			_, err = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			done <- err
		}()
		return done
	}

	// 使用自定义 CA 校验成功。
	caListener, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer caListener.Close()
	serverDone := runHTTPProxy(t, caListener)
	dialer, err := NewDialer(Options{
		Protocol:   protocolHTTPS,
		Address:    caListener.Addr().String(),
		CAFile:     certFile,
		BaseDialer: tunnel.TCPDialer{Timeout: 2 * time.Second},
		Timeout:    2 * time.Second,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", "target.example:2200")
	if err != nil {
		t.Fatalf("DialContext returned error: %v", err)
	}
	_ = conn.Close()
	if err := <-serverDone; err != nil {
		t.Fatalf("proxy server error: %v", err)
	}

	// 显式配置 insecure_skip_verify 时允许自签证书。
	insecureListener, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer insecureListener.Close()
	serverDone = runHTTPProxy(t, insecureListener)
	var logs bytes.Buffer
	dialer, err = NewDialer(Options{
		Protocol:           protocolHTTPS,
		Address:            insecureListener.Addr().String(),
		InsecureSkipVerify: true,
		BaseDialer:         tunnel.TCPDialer{Timeout: 2 * time.Second},
		Timeout:            2 * time.Second,
		Logger:             slog.New(slog.NewTextHandler(&logs, nil)),
	})
	if err != nil {
		t.Fatalf("NewDialer insecure returned error: %v", err)
	}
	conn, err = dialer.DialContext(context.Background(), "tcp", "target.example:2200")
	if err != nil {
		t.Fatalf("DialContext insecure returned error: %v", err)
	}
	_ = conn.Close()
	if err := <-serverDone; err != nil {
		t.Fatalf("proxy server error: %v", err)
	}

	// 未信任的自签证书必须握手失败。
	failListener, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer failListener.Close()
	failDone := make(chan error, 1)
	go func() {
		conn, err := failListener.Accept()
		if err != nil {
			failDone <- err
			return
		}
		defer conn.Close()
		_, err = bufio.NewReader(conn).ReadByte()
		failDone <- err
	}()
	dialer, err = NewDialer(Options{
		Protocol:   protocolHTTPS,
		Address:    failListener.Addr().String(),
		BaseDialer: tunnel.TCPDialer{Timeout: 2 * time.Second},
		Timeout:    2 * time.Second,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}
	if _, err := dialer.DialContext(context.Background(), "tcp", "target.example:2200"); err == nil {
		t.Fatal("expected TLS verification error")
	}
	_ = failListener.Close()
	<-failDone
}

// TestSOCKS5ProxyDial 检查 SOCKS5 无认证、认证、代理失败与超时路径。
func TestSOCKS5ProxyDial(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	startProxy := func(t *testing.T, requireAuth bool, replyStatus byte, stall bool) (string, <-chan string) {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		info := make(chan string, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				info <- "accept error: " + err.Error()
				return
			}
			defer conn.Close()
			if stall {
				time.Sleep(500 * time.Millisecond)
				info <- "stalled"
				return
			}
			reader := bufio.NewReader(conn)
			version, err := reader.ReadByte()
			if err != nil || version != 5 {
				info <- "bad version"
				return
			}
			methodCount, err := reader.ReadByte()
			if err != nil {
				info <- "bad method count"
				return
			}
			methods := make([]byte, methodCount)
			if _, err := io.ReadFull(reader, methods); err != nil {
				info <- "bad methods"
				return
			}
			if requireAuth {
				if _, err := conn.Write([]byte{5, 2}); err != nil {
					info <- "write auth method failed"
					return
				}
				authVersion, err := reader.ReadByte()
				if err != nil || authVersion != 1 {
					info <- "bad auth version"
					return
				}
				user, err := readSocksString(reader)
				if err != nil {
					info <- "bad auth user"
					return
				}
				password, err := readSocksString(reader)
				if err != nil {
					info <- "bad auth password"
					return
				}
				if user != "user" || password != "pass" {
					_, _ = conn.Write([]byte{1, 1})
					info <- "auth rejected"
					return
				}
				if _, err := conn.Write([]byte{1, 0}); err != nil {
					info <- "write auth status failed"
					return
				}
			} else {
				if _, err := conn.Write([]byte{5, 0}); err != nil {
					info <- "write method failed"
					return
				}
			}

			header := make([]byte, 4)
			if _, err := io.ReadFull(reader, header); err != nil {
				info <- "bad request header"
				return
			}
			host, err := readSocksTarget(reader, header[3])
			if err != nil {
				info <- "bad request target"
				return
			}
			port := make([]byte, 2)
			if _, err := io.ReadFull(reader, port); err != nil {
				info <- "bad request port"
				return
			}
			if _, err := conn.Write([]byte{5, replyStatus, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
				info <- "write reply failed"
				return
			}
			info <- host
			if replyStatus == 0 {
				_, _ = io.Copy(io.Discard, reader)
			}
		}()
		return listener.Addr().String(), info
	}

	// 无认证 SOCKS5，并验证域名按 FQDN 发送给代理解析。
	address, info := startProxy(t, false, 0, false)
	dialer, err := NewDialer(Options{
		Protocol:   protocolSOCKS5,
		Address:    address,
		BaseDialer: tunnel.TCPDialer{Timeout: 2 * time.Second},
		Timeout:    2 * time.Second,
		Logger:     logger,
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", "target.example:2200")
	if err != nil {
		t.Fatalf("DialContext no-auth returned error: %v", err)
	}
	_ = conn.Close()
	if got := <-info; got != "target.example" {
		t.Fatalf("recorded host = %q, want target.example", got)
	}

	// 用户名密码认证 SOCKS5。
	address, info = startProxy(t, true, 0, false)
	dialer, err = NewDialer(Options{
		Protocol:   protocolSOCKS5,
		Address:    address,
		Username:   "user",
		Password:   "pass",
		BaseDialer: tunnel.TCPDialer{Timeout: 2 * time.Second},
		Timeout:    2 * time.Second,
		Logger:     logger,
	})
	if err != nil {
		t.Fatalf("NewDialer auth returned error: %v", err)
	}
	conn, err = dialer.DialContext(context.Background(), "tcp", "target.example:2200")
	if err != nil {
		t.Fatalf("DialContext auth returned error: %v", err)
	}
	_ = conn.Close()
	if got := <-info; got != "target.example" {
		t.Fatalf("recorded host = %q, want target.example", got)
	}

	// 代理拒绝连接。
	address, info = startProxy(t, false, 5, false)
	dialer, err = NewDialer(Options{
		Protocol:   protocolSOCKS5,
		Address:    address,
		BaseDialer: tunnel.TCPDialer{Timeout: 2 * time.Second},
		Timeout:    2 * time.Second,
		Logger:     logger,
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}
	if _, err := dialer.DialContext(context.Background(), "tcp", "target.example:2200"); err == nil {
		t.Fatal("expected SOCKS5 rejection error")
	}
	<-info

	// 代理无响应导致超时。
	address, info = startProxy(t, false, 0, true)
	dialer, err = NewDialer(Options{
		Protocol:   protocolSOCKS5,
		Address:    address,
		BaseDialer: tunnel.TCPDialer{Timeout: 2 * time.Second},
		Timeout:    50 * time.Millisecond,
		Logger:     logger,
	})
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}
	if _, err := dialer.DialContext(context.Background(), "tcp", "target.example:2200"); err == nil {
		t.Fatal("expected SOCKS5 timeout error")
	}
	<-info
}

// readSocksString 读取 SOCKS5/用户名密码协议中的单字节长度字符串。
func readSocksString(reader *bufio.Reader) (string, error) {
	length, err := reader.ReadByte()
	if err != nil {
		return "", err
	}
	data := make([]byte, int(length))
	if _, err := io.ReadFull(reader, data); err != nil {
		return "", err
	}
	return string(data), nil
}

// readSocksTarget 读取 SOCKS5 CONNECT 请求中的目标主机。
func readSocksTarget(reader *bufio.Reader, addressType byte) (string, error) {
	switch addressType {
	case 1:
		data := make([]byte, 4)
		_, err := io.ReadFull(reader, data)
		return net.IP(data).String(), err
	case 3:
		return readSocksString(reader)
	case 4:
		data := make([]byte, 16)
		_, err := io.ReadFull(reader, data)
		return net.IP(data).String(), err
	default:
		return "", errors.New("unknown address type")
	}
}

// TestForwardDialerAdapter 检查 forwardDialer 的 Dial 与 DialContext 适配。
func TestForwardDialerAdapter(t *testing.T) {
	base := &fakeDialer{conn: &scriptedConn{}}
	adapter := forwardDialer{dialer: base}
	if _, err := adapter.Dial("tcp", "proxy.example:1080"); err != nil {
		t.Fatalf("Dial returned error: %v", err)
	}
	if _, err := adapter.DialContext(context.Background(), "tcp", "proxy.example:1080"); err != nil {
		t.Fatalf("DialContext returned error: %v", err)
	}
}

// writeTestCertificate 生成带 127.0.0.1 与 localhost SAN 的自签证书及私钥。
func writeTestCertificate(t *testing.T) string {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "proxy.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "proxy.crt")
	keyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile
}
