package tlsupgrade

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"fort-tunnel/internal/auth"
	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/identity"
	"fort-tunnel/internal/tlsidentity"
)

// authUser 构造测试用户。
func authUser(name, secret string) auth.User {
	return auth.User{Name: name, Secret: secret}
}

// newTestServer 创建使用可注入认证器的 TLS 升级服务端。
func newTestServer(t *testing.T, spec hashspec.Spec, user identity.Identity, logger *slog.Logger) *Server {
	t.Helper()
	server, err := NewServer(ServerOptions{
		Authenticator: funcAuthenticator(func(_ context.Context, conn net.Conn) (net.Conn, identity.Identity, error) {
			return conn, user, nil
		}),
		Spec:                  spec,
		ProtocolTag:           "ASPTLS-v2",
		Protocol:              "asptls",
		CertificateIdentity:   CertificateIdentityUserID,
		HandshakeTotalTimeout: 2 * time.Second,
		Logger:                logger,
	})
	if err != nil {
		t.Fatalf("NewServer returned error: %v", err)
	}
	return server
}

// TestNewServerValidation 检查服务端构造参数校验与默认日志器。
func TestNewServerValidation(t *testing.T) {
	spec := testSpec(t)
	user := testIdentity(t, spec)
	base := ServerOptions{
		Authenticator: funcAuthenticator(func(_ context.Context, conn net.Conn) (net.Conn, identity.Identity, error) {
			return conn, user, nil
		}),
		Spec:                  spec,
		ProtocolTag:           "ASPTLS-v2",
		Protocol:              "asptls",
		CertificateIdentity:   CertificateIdentityUserID,
		HandshakeTotalTimeout: time.Second,
	}

	cases := []struct {
		name   string
		mutate func(*ServerOptions)
	}{
		{"nil authenticator", func(o *ServerOptions) { o.Authenticator = nil }},
		{"invalid spec", func(o *ServerOptions) { o.Spec = hashspec.Spec{} }},
		{"empty tag", func(o *ServerOptions) { o.ProtocolTag = "" }},
		{"empty protocol", func(o *ServerOptions) { o.Protocol = "" }},
		{"invalid certificate identity", func(o *ServerOptions) { o.CertificateIdentity = CertificateIdentity("bad") }},
		{"zero timeout", func(o *ServerOptions) { o.HandshakeTotalTimeout = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := base
			tc.mutate(&options)
			if _, err := NewServer(options); err == nil {
				t.Fatal("expected constructor error")
			}
		})
	}

	created, err := NewServer(base)
	if err != nil {
		t.Fatalf("NewServer returned error: %v", err)
	}
	if created.logger == nil {
		t.Fatal("expected default logger")
	}
}

// TestServerHandshakeNilConn 检查空连接。
func TestServerHandshakeNilConn(t *testing.T) {
	spec := testSpec(t)
	server := newTestServer(t, spec, testIdentity(t, spec), discardLogger())
	if _, err := server.Handshake(context.Background(), nil); err == nil {
		t.Fatal("expected nil connection error")
	}
}

// TestServerHandshakeSuccessAndCache 检查 TLS 1.3 握手成功与配置缓存。
func TestServerHandshakeSuccessAndCache(t *testing.T) {
	spec := testSpec(t)
	user := testIdentity(t, spec)
	server := newTestServer(t, spec, user, discardLogger())
	credentials, err := tlsidentity.Build(spec, "ASPTLS-v2", user.Secret, user.UserID)
	if err != nil {
		t.Fatalf("tlsidentity.Build returned error: %v", err)
	}

	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	serverResult := make(chan error, 1)
	go func() {
		upgraded, err := server.Handshake(context.Background(), serverConn)
		if err == nil {
			_ = upgraded.Close()
		}
		serverResult <- err
	}()

	client := tls.Client(clientConn, tlsidentity.ClientConfig(credentials))
	_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))
	if err := client.Handshake(); err != nil {
		t.Fatalf("client TLS handshake returned error: %v", err)
	}
	_ = client.Close()
	if err := <-serverResult; err != nil {
		t.Fatalf("server Handshake returned error: %v", err)
	}

	first, err := server.configFor(user)
	if err != nil {
		t.Fatalf("configFor returned error: %v", err)
	}
	second, err := server.configFor(user)
	if err != nil {
		t.Fatalf("configFor second call returned error: %v", err)
	}
	if first != second {
		t.Fatal("expected cached TLS config")
	}
}

// TestServerConfigForDerivationError 检查配置派生失败。
func TestServerConfigForDerivationError(t *testing.T) {
	spec := testSpec(t)
	user := testIdentity(t, spec)
	broken := &Server{
		spec:                hashspec.Spec{},
		configs:             make(map[string]*tls.Config),
		certificateIdentity: CertificateIdentityUserID,
	}
	if _, err := broken.configFor(user); err == nil {
		t.Fatal("expected credential derivation error")
	}
}

// TestServerConfigForUserNameIdentity 检查按 USER_NAME 派生证书、缓存及密钥轮换隔离。
func TestServerConfigForUserNameIdentity(t *testing.T) {
	spec := testSpec(t)
	user := testIdentity(t, spec)
	server, err := NewServer(ServerOptions{
		Authenticator:         funcAuthenticator(func(_ context.Context, conn net.Conn) (net.Conn, identity.Identity, error) { return conn, user, nil }),
		Spec:                  spec,
		ProtocolTag:           "HASPTLS-v3",
		Protocol:              "hasptls",
		CertificateIdentity:   CertificateIdentityUserName,
		HandshakeTotalTimeout: time.Second,
		Logger:                discardLogger(),
	})
	if err != nil {
		t.Fatalf("NewServer returned error: %v", err)
	}
	first, err := server.configFor(user)
	if err != nil {
		t.Fatalf("configFor returned error: %v", err)
	}
	second, err := server.configFor(user)
	if err != nil {
		t.Fatalf("configFor second call returned error: %v", err)
	}
	if first != second {
		t.Fatal("expected cached TLS config")
	}
	credentials, err := tlsidentity.BuildWithUserName(spec, "HASPTLS-v3", user.Secret, user.Name)
	if err != nil {
		t.Fatalf("tlsidentity.BuildWithUserName returned error: %v", err)
	}
	if len(first.Certificates) != 1 || len(first.Certificates[0].Certificate) != 1 ||
		len(credentials.Certificate.Certificate) != 1 {
		t.Fatal("unexpected certificate chain")
	}
	if !bytes.Equal(first.Certificates[0].Certificate[0], credentials.Certificate.Certificate[0]) {
		t.Fatal("server config certificate does not match USER_NAME derivation")
	}

	rotated := user
	rotated.Secret = []byte("rotated-main-secret")
	third, err := server.configFor(rotated)
	if err != nil {
		t.Fatalf("configFor rotated returned error: %v", err)
	}
	if third == first {
		t.Fatal("rotated secret must not reuse cached TLS config")
	}
}

// TestBuildCredentialsErrors 检查证书身份字段与派生错误分支。
func TestBuildCredentialsErrors(t *testing.T) {
	spec := testSpec(t)
	user := testIdentity(t, spec)
	if _, err := buildCredentials(spec, "HASPTLS-v3", CertificateIdentity("bad"), user); err == nil {
		t.Fatal("expected invalid certificate identity error")
	}
	invalidUser := user
	invalidUser.Name = ""
	if _, err := buildCredentials(spec, "HASPTLS-v3", CertificateIdentityUserName, invalidUser); err == nil {
		t.Fatal("expected invalid user name error")
	}
}

// TestServerHandshakeErrors 检查认证、配置、期限与握手错误路径。
func TestServerHandshakeErrors(t *testing.T) {
	spec := testSpec(t)
	user := testIdentity(t, spec)
	authErr := errors.New("auth failed")

	t.Run("authenticator error", func(t *testing.T) {
		server, err := NewServer(ServerOptions{
			Authenticator: funcAuthenticator(func(context.Context, net.Conn) (net.Conn, identity.Identity, error) {
				return nil, identity.Identity{}, authErr
			}),
			Spec: spec, ProtocolTag: "ASPTLS-v2", Protocol: "asptls",
			CertificateIdentity:   CertificateIdentityUserID,
			HandshakeTotalTimeout: time.Second, Logger: discardLogger(),
		})
		if err != nil {
			t.Fatalf("NewServer returned error: %v", err)
		}
		serverConn, clientConn := net.Pipe()
		defer clientConn.Close()
		if _, err := server.Handshake(context.Background(), serverConn); !errors.Is(err, authErr) {
			t.Fatalf("error = %v, want %v", err, authErr)
		}
	})

	t.Run("config derivation error", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		defer serverConn.Close()
		defer clientConn.Close()
		broken := &Server{
			authenticator: funcAuthenticator(func(_ context.Context, conn net.Conn) (net.Conn, identity.Identity, error) {
				return conn, user, nil
			}),
			spec:                  hashspec.Spec{},
			protocolTag:           "ASPTLS-v2",
			protocol:              "asptls",
			HandshakeTotalTimeout: time.Second,
			logger:                discardLogger(),
			configs:               make(map[string]*tls.Config),
			certificateIdentity:   CertificateIdentityUserID,
		}
		if _, err := broken.Handshake(context.Background(), serverConn); err == nil {
			t.Fatal("expected config derivation error")
		}
	})

	t.Run("set deadline error", func(t *testing.T) {
		server, err := NewServer(ServerOptions{
			Authenticator: funcAuthenticator(func(_ context.Context, conn net.Conn) (net.Conn, identity.Identity, error) {
				return conn, user, nil
			}),
			Spec: spec, ProtocolTag: "ASPTLS-v2", Protocol: "asptls",
			CertificateIdentity:   CertificateIdentityUserID,
			HandshakeTotalTimeout: time.Second, Logger: discardLogger(),
		})
		if err != nil {
			t.Fatalf("NewServer returned error: %v", err)
		}
		conn := &fakeConn{remote: testAddr("192.0.2.1:1"), setDeadlineErr: errors.New("set failed")}
		_, err = server.Handshake(context.Background(), conn)
		if err == nil || !strings.Contains(err.Error(), "set asptls handshake deadline") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("tls handshake error logged", func(t *testing.T) {
		var output strings.Builder
		logger := slog.New(slog.NewJSONHandler(&output, nil))
		server := newTestServer(t, spec, user, logger)
		conn := &fakeConn{remote: testAddr("192.0.2.10:1234")}
		_, err := server.Handshake(context.Background(), conn)
		if err == nil {
			t.Fatal("expected TLS handshake error")
		}
		record := decodeLastLogRecord(t, output.String())
		if record["protocol"] != "asptls" || record["remote_ip"] != "192.0.2.10" ||
			record["event"] != "tls_handshake_failure" {
			t.Fatalf("unexpected log record: %#v", record)
		}
	})

	t.Run("clear deadline error", func(t *testing.T) {
		server := newTestServer(t, spec, user, discardLogger())
		credentials, err := tlsidentity.Build(spec, "ASPTLS-v2", user.Secret, user.UserID)
		if err != nil {
			t.Fatalf("tlsidentity.Build returned error: %v", err)
		}
		serverConn, clientConn := net.Pipe()
		wrapped := &deadlineErrorConn{Conn: serverConn, failAt: 2}
		result := make(chan error, 1)
		go func() {
			_, err := server.Handshake(context.Background(), wrapped)
			result <- err
		}()
		client := tls.Client(clientConn, tlsidentity.ClientConfig(credentials))
		_ = clientConn.SetDeadline(time.Now().Add(2 * time.Second))
		_ = client.Handshake()
		_ = client.Close()
		if err := <-result; err == nil || !strings.Contains(err.Error(), "clear asptls handshake deadline") {
			t.Fatalf("error = %v", err)
		}
	})
}

// TestLogTLSHandshakeFailure 检查失败日志的通用与超时原因字段。
func TestLogTLSHandshakeFailure(t *testing.T) {
	var output strings.Builder
	logger := slog.New(slog.NewJSONHandler(&output, nil))

	logTLSHandshakeFailure(context.Background(), logger, "asptls",
		&fakeConn{remote: testAddr("192.0.2.10:1234")}, errors.New("boom"))
	record := decodeLastLogRecord(t, output.String())
	if record["reason"] != reasonHandshakeFailed || record["protocol"] != "asptls" ||
		record["remote_ip"] != "192.0.2.10" || record["event"] != "tls_handshake_failure" {
		t.Fatalf("unexpected log record: %#v", record)
	}

	output.Reset()
	logTLSHandshakeFailure(context.Background(), logger, "hasptls",
		&fakeConn{remote: testAddr("[2001:db8::1]:1234")}, timeoutError{})
	record = decodeLastLogRecord(t, output.String())
	if record["reason"] != reasonHandshakeTimeout || record["remote_ip"] != "2001:db8::1" {
		t.Fatalf("unexpected timeout log record: %#v", record)
	}
}

// TestNewClientValidation 检查客户端构造参数校验。
func TestNewClientValidation(t *testing.T) {
	spec := testSpec(t)
	user := testIdentity(t, spec)
	base := ClientOptions{
		BaseDialer:            fakeDialer{conn: &fakeConn{}},
		Spec:                  spec,
		ProtocolTag:           "ASPTLS-v2",
		Protocol:              "asptls",
		CertificateIdentity:   CertificateIdentityUserID,
		Identity:              user,
		HandshakeTotalTimeout: time.Second,
	}
	cases := []struct {
		name   string
		mutate func(*ClientOptions)
	}{
		{"nil base dialer", func(o *ClientOptions) { o.BaseDialer = nil }},
		{"invalid spec", func(o *ClientOptions) { o.Spec = hashspec.Spec{} }},
		{"empty tag", func(o *ClientOptions) { o.ProtocolTag = "" }},
		{"empty protocol", func(o *ClientOptions) { o.Protocol = "" }},
		{"invalid certificate identity", func(o *ClientOptions) { o.CertificateIdentity = CertificateIdentity("bad") }},
		{"zero timeout", func(o *ClientOptions) { o.HandshakeTotalTimeout = 0 }},
		{"invalid credentials", func(o *ClientOptions) { o.Identity.Secret = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := base
			tc.mutate(&options)
			if _, err := NewClient(options); err == nil {
				t.Fatal("expected constructor error")
			}
		})
	}
}

// TestNewClientUserNameIdentity 检查客户端按 USER_NAME 派生证书可构造成功。
func TestNewClientUserNameIdentity(t *testing.T) {
	spec := testSpec(t)
	user := testIdentity(t, spec)
	client, err := NewClient(ClientOptions{
		BaseDialer:            fakeDialer{conn: &fakeConn{}},
		Spec:                  spec,
		ProtocolTag:           "HASPTLS-v3",
		Protocol:              "hasptls",
		CertificateIdentity:   CertificateIdentityUserName,
		Identity:              user,
		HandshakeTotalTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient returned error: %v", err)
	}
	if client == nil {
		t.Fatal("expected client")
	}
}

// TestClientDialContextSuccess 检查客户端握手成功返回 TLS 连接。
func TestClientDialContextSuccess(t *testing.T) {
	spec := testSpec(t)
	user := testIdentity(t, spec)
	credentials, err := tlsidentity.Build(spec, "ASPTLS-v2", user.Secret, user.UserID)
	if err != nil {
		t.Fatalf("tlsidentity.Build returned error: %v", err)
	}
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	serverResult := make(chan error, 1)
	go func() {
		serverTLS := tls.Server(serverConn, tlsidentity.ServerConfig(credentials))
		err := serverTLS.Handshake()
		if err == nil {
			_ = serverTLS.Close()
		}
		serverResult <- err
	}()

	client, err := NewClient(ClientOptions{
		BaseDialer:            fakeDialer{conn: clientConn},
		Spec:                  spec,
		ProtocolTag:           "ASPTLS-v2",
		Protocol:              "asptls",
		CertificateIdentity:   CertificateIdentityUserID,
		Identity:              user,
		HandshakeTotalTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient returned error: %v", err)
	}
	conn, err := client.DialContext(context.Background(), "tcp", "server:1")
	if err != nil {
		t.Fatalf("DialContext returned error: %v", err)
	}
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		t.Fatalf("connection type = %T, want *tls.Conn", conn)
	}
	if state := tlsConn.ConnectionState(); state.Version != tls.VersionTLS13 {
		t.Fatalf("TLS version = %x", state.Version)
	}
	_ = conn.Close()
	if err := <-serverResult; err != nil {
		t.Fatalf("server TLS handshake returned error: %v", err)
	}
}

// TestClientDialContextErrors 检查拨号、期限、握手与清除期限错误。
func TestClientDialContextErrors(t *testing.T) {
	spec := testSpec(t)
	user := testIdentity(t, spec)
	newClient := func(dialer fakeDialer) *Client {
		client, err := NewClient(ClientOptions{
			BaseDialer:            dialer,
			Spec:                  spec,
			ProtocolTag:           "ASPTLS-v2",
			Protocol:              "asptls",
			CertificateIdentity:   CertificateIdentityUserID,
			Identity:              user,
			HandshakeTotalTimeout: time.Second,
		})
		if err != nil {
			t.Fatalf("NewClient returned error: %v", err)
		}
		return client
	}

	t.Run("dial error", func(t *testing.T) {
		client := newClient(fakeDialer{err: errors.New("dial failed")})
		if _, err := client.DialContext(context.Background(), "tcp", "server:1"); err == nil {
			t.Fatal("expected dial error")
		}
	})

	t.Run("set deadline error", func(t *testing.T) {
		client := newClient(fakeDialer{conn: &fakeConn{setDeadlineErr: errors.New("set failed")}})
		if _, err := client.DialContext(context.Background(), "tcp", "server:1"); err == nil ||
			!strings.Contains(err.Error(), "set asptls handshake deadline") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("handshake failure", func(t *testing.T) {
		client := newClient(fakeDialer{conn: &fakeConn{}})
		if _, err := client.DialContext(context.Background(), "tcp", "server:1"); err == nil ||
			!strings.Contains(err.Error(), "asptls client handshake") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("clear deadline error", func(t *testing.T) {
		credentials, err := tlsidentity.Build(spec, "ASPTLS-v2", user.Secret, user.UserID)
		if err != nil {
			t.Fatalf("tlsidentity.Build returned error: %v", err)
		}
		serverConn, clientConn := net.Pipe()
		wrapped := &deadlineErrorConn{Conn: clientConn, failAt: 2}
		serverResult := make(chan error, 1)
		go func() {
			serverTLS := tls.Server(serverConn, tlsidentity.ServerConfig(credentials))
			err := serverTLS.Handshake()
			_ = serverTLS.Close()
			serverResult <- err
		}()
		client := newClient(fakeDialer{conn: wrapped})
		_, err = client.DialContext(context.Background(), "tcp", "server:1")
		if err == nil || !strings.Contains(err.Error(), "clear asptls handshake deadline") {
			t.Fatalf("error = %v", err)
		}
		<-serverResult
	})
}
