package hasp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/identity"
)

// TestFrameRoundTrip 检查三类握手消息的布局与编解码。
func TestFrameRoundTrip(t *testing.T) {
	spec := testSpec(t)
	user := testUser(t, spec, "alice", "alice-secret")
	clientSalt := fillSalt(1)
	serverSalt := fillSalt(2)

	hello := validHello(spec, user, clientSalt)
	if len(hello) != fixedAuthDataSize+1+len(user.Name) {
		t.Fatalf("HELLO size = %d, want %d", len(hello), fixedAuthDataSize+1+len(user.Name))
	}
	decodedHello, err := readHello(bytes.NewReader(hello))
	if err != nil {
		t.Fatalf("readHello returned error: %v", err)
	}
	if decodedHello.salt != clientSalt || decodedHello.userName != user.Name ||
		decodedHello.hmac != computeHelloHMAC(spec, user.Secret, clientSalt, user.Name) {
		t.Fatal("decoded HELLO mismatch")
	}

	challenge := validChallenge(spec, user, clientSalt, serverSalt)
	if len(challenge) != 96 {
		t.Fatalf("CHALLENGE size = %d, want 96", len(challenge))
	}
	decodedChallenge := decodeChallenge(challenge)
	if decodedChallenge.salt != serverSalt || decodedChallenge.hmac != computeChallengeHMAC(spec, user.Secret, clientSalt, serverSalt, user.Name) {
		t.Fatal("decoded CHALLENGE mismatch")
	}

	response := validResponse(spec, user, clientSalt, serverSalt)
	if len(response) != 32 {
		t.Fatalf("RESPONSE size = %d, want 32", len(response))
	}
	if response != assembleResponse(computeResponseHMAC(spec, user.Secret, clientSalt, serverSalt, user.Name)) {
		t.Fatal("RESPONSE mismatch")
	}
}

// TestReadHelloValidation 检查 HELLO 变长字段的截断与非法用户名处理。
func TestReadHelloValidation(t *testing.T) {
	spec := testSpec(t)
	user := testUser(t, spec, "alice", "alice-secret")
	valid := validHello(spec, user, fillSalt(1))

	cases := []struct {
		name string
		raw  []byte
	}{
		{"short fixed", valid[:SaltSize]},
		{"missing length", valid[:fixedAuthDataSize]},
		{"zero length", append(append([]byte{}, valid[:fixedAuthDataSize]...), 0)},
		{"short username", append(append([]byte{}, valid[:fixedAuthDataSize]...), 5, 'a', 'l')},
		{"invalid utf8", append(append([]byte{}, valid[:fixedAuthDataSize]...), 2, 0xff, 0xfe)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := readHello(bytes.NewReader(tc.raw)); err == nil {
				t.Fatal("expected readHello error")
			}
		})
	}
}

// TestFixedVectors 使用独立实现生成的固定向量校验 HASP v3 消息与 HMAC。
func TestFixedVectors(t *testing.T) {
	spec := testSpec(t)
	user := testUser(t, spec, "alice", "fixed-test-secret")
	if got := hex.EncodeToString(user.Secret); got != "07e48546899df717b20dbbcf650d67ff5bb0d6a71a27c29c2798e27744dfb4b5" {
		t.Fatalf("MAIN_SECRET = %s", got)
	}

	var clientSalt, serverSalt [SaltSize]byte
	for i := range clientSalt {
		clientSalt[i] = byte(i)
		serverSalt[i] = byte(i + 64)
	}
	hello := validHello(spec, user, clientSalt)
	challenge := validChallenge(spec, user, clientSalt, serverSalt)
	response := validResponse(spec, user, clientSalt, serverSalt)

	if got := hex.EncodeToString(hello); got != "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f4d688193d1459ad454592a62b37c963cc67adbd213a9a08c7236adbee7c812a705616c696365" {
		t.Fatalf("HANDSHAKE_HELLO = %s", got)
	}
	if got := hex.EncodeToString(challenge[:]); got != "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f3a4e3772a3c7fb819b0d0963f9000e34762cde2d72f1a39b51e2a319ae679914" {
		t.Fatalf("HANDSHAKE_CHALLENGE = %s", got)
	}
	if got := hex.EncodeToString(response[:]); got != "2ae3d09d75c0da00e1fae154779b96a855b1c57ddfa8fe3fb3abeb48d269e8b3" {
		t.Fatalf("HANDSHAKE_RESPONSE = %s", got)
	}
}

// TestProtocolTagSeparatesMessageTypes 检查三类 HMAC 输入互不相同且包含标签。
func TestProtocolTagSeparatesMessageTypes(t *testing.T) {
	spec := testSpec(t)
	user := testUser(t, spec, "alice", "alice-secret")
	clientSalt := fillSalt(3)
	serverSalt := fillSalt(4)

	hello := computeHelloHMAC(spec, user.Secret, clientSalt, user.Name)
	challenge := computeChallengeHMAC(spec, user.Secret, clientSalt, serverSalt, user.Name)
	response := computeResponseHMAC(spec, user.Secret, clientSalt, serverSalt, user.Name)
	if hmac.Equal(hello[:], challenge[:]) || hmac.Equal(hello[:], response[:]) || hmac.Equal(challenge[:], response[:]) {
		t.Fatal("HASP HMAC outputs for different messages must differ")
	}
}

// TestStepDeadline 检查组步期限与总期限的较早起效。
func TestStepDeadline(t *testing.T) {
	now := time.Now()
	if got := stepDeadline(now.Add(time.Hour), time.Nanosecond); !got.Before(now.Add(time.Second)) {
		t.Fatalf("short step deadline not applied: %v", got)
	}
	if got := stepDeadline(now, time.Hour); !got.Equal(now) {
		t.Fatalf("overall deadline not applied: %v", got)
	}
}

// TestNewAuthenticatorValidation 检查服务端构造参数校验与默认值。
func TestNewAuthenticatorValidation(t *testing.T) {
	spec := testSpec(t)
	registry := testRegistry(t, spec)
	base := AuthenticatorOptions{
		Hash:                  spec,
		Directory:             registry,
		Protocol:              "hasp",
		HandshakeTotalTimeout: time.Second,
		StepTimeout:           time.Second,
	}
	cases := []struct {
		name   string
		mutate func(*AuthenticatorOptions)
	}{
		{"invalid hash", func(o *AuthenticatorOptions) { o.Hash = hashspec.Spec{} }},
		{"nil directory", func(o *AuthenticatorOptions) { o.Directory = nil }},
		{"invalid protocol", func(o *AuthenticatorOptions) { o.Protocol = "asp" }},
		{"zero handshake total timeout", func(o *AuthenticatorOptions) { o.HandshakeTotalTimeout = 0 }},
		{"zero step timeout", func(o *AuthenticatorOptions) { o.StepTimeout = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := base
			tc.mutate(&options)
			if _, err := NewAuthenticator(options); err == nil {
				t.Fatal("expected constructor error")
			}
		})
	}

	created, err := NewAuthenticator(base)
	if err != nil {
		t.Fatalf("NewAuthenticator returned error: %v", err)
	}
	if created.logger == nil || created.random == nil {
		t.Fatal("expected default logger and random source")
	}
	if len(created.dummySecret) != spec.Size {
		t.Fatalf("dummy secret length = %d, want %d", len(created.dummySecret), spec.Size)
	}
}

// TestAuthenticatorHandshakeSuccessAndLogs 检查成功握手、流水线数据保留与日志字段。
func TestAuthenticatorHandshakeSuccessAndLogs(t *testing.T) {
	spec := testSpec(t)
	user := testUser(t, spec, "alice", "alice-secret")
	registry := testRegistry(t, spec)
	clientSalt := fillSalt(11)
	serverSalt := fillSalt(12)
	hello := validHello(spec, user, clientSalt)
	response := validResponse(spec, user, clientSalt, serverSalt)

	var logOutput bytes.Buffer
	logger := slogJSON(&logOutput)
	authenticator := newTestAuthenticator(t, spec, registry, logger, bytes.NewReader(serverSalt[:]))
	conn := &fakeConn{
		remote:  testAddr("192.0.2.10:1234"),
		readBuf: append(append([]byte{}, hello...), append(response[:], []byte("data")...)...),
	}
	upgraded, returned, err := authenticator.HandshakeIdentity(context.Background(), conn)
	if err != nil {
		t.Fatalf("HandshakeIdentity returned error: %v", err)
	}
	if upgraded != conn || returned.Name != user.Name {
		t.Fatalf("unexpected upgraded conn or user: %#v", returned)
	}
	record := decodeLastLogRecord(t, logOutput.String())
	if record["msg"] != "hasp authentication success" || record["user"] != "alice" ||
		record["remote_ip"] != "192.0.2.10" || record["protocol"] != "hasp" {
		t.Fatalf("unexpected success log: %#v", record)
	}
}

// TestAuthenticatorLookupDeadline 检查用户目录查询 context 携带握手步骤期限。
func TestAuthenticatorLookupDeadline(t *testing.T) {
	spec := testSpec(t)
	user := testUser(t, spec, "alice", "alice-secret")
	clientSalt := fillSalt(13)
	serverSalt := fillSalt(14)
	hello := validHello(spec, user, clientSalt)
	response := validResponse(spec, user, clientSalt, serverSalt)
	directory := &deadlineDirectory{user: user}
	authenticator := newTestAuthenticator(t, spec, directory, discardLogger(), bytes.NewReader(serverSalt[:]))
	conn := &fakeConn{readBuf: append(append([]byte{}, hello...), response[:]...)}
	if _, _, err := authenticator.HandshakeIdentity(context.Background(), conn); err != nil {
		t.Fatalf("HandshakeIdentity returned error: %v", err)
	}
	if !directory.hasDeadline {
		t.Fatal("lookup context has no deadline")
	}
	if remaining := time.Until(directory.deadline); remaining <= 0 || remaining > time.Minute+time.Second {
		t.Fatalf("lookup deadline remaining = %v", remaining)
	}
}

// TestAuthenticatorRejectsInvalidInput 检查未知用户、错误 HMAC、重放结构错误与日志字段。
func TestAuthenticatorRejectsInvalidInput(t *testing.T) {
	spec := testSpec(t)
	user := testUser(t, spec, "alice", "alice-secret")
	unknown := testUser(t, spec, "bob", "bob-secret")
	registry := testRegistry(t, spec)
	clientSalt := fillSalt(21)
	serverSalt := fillSalt(22)

	valid := validHello(spec, user, clientSalt)
	badHello := append([]byte{}, valid...)
	badHello[SaltSize] ^= 0xff
	unknownHello := validHello(spec, unknown, clientSalt)
	response := validResponse(spec, user, clientSalt, serverSalt)
	badResponse := response
	badResponse[0] ^= 0xff
	zeroLengthHello := append(append([]byte{}, valid[:fixedAuthDataSize]...), 0)
	invalidUTF8Hello := append(append([]byte{}, valid[:fixedAuthDataSize]...), 2, 0xff, 0xfe)

	cases := []struct {
		name   string
		read   []byte
		reason string
		random func() io.Reader
	}{
		{"unknown user", unknownHello, "unknown_user", func() io.Reader { return bytes.NewReader(serverSalt[:]) }},
		{"bad hello hmac", badHello, "bad_hmac", func() io.Reader { return bytes.NewReader(serverSalt[:]) }},
		{"bad response hmac", append(append([]byte{}, valid...), badResponse[:]...), "bad_hmac", func() io.Reader { return bytes.NewReader(serverSalt[:]) }},
		{"incomplete hello", []byte("short"), "frame_incomplete", func() io.Reader { return bytes.NewReader(serverSalt[:]) }},
		{"zero user name length", zeroLengthHello, "invalid_frame", func() io.Reader { return bytes.NewReader(serverSalt[:]) }},
		{"invalid user name utf8", invalidUTF8Hello, "invalid_frame", func() io.Reader { return bytes.NewReader(serverSalt[:]) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			authenticator := newTestAuthenticator(t, spec, registry, slogJSON(&output), tc.random())
			conn := &fakeConn{remote: testAddr("[2001:db8::1]:1234"), readBuf: append([]byte{}, tc.read...)}
			_, _, err := authenticator.HandshakeIdentity(context.Background(), conn)
			if !errors.Is(err, ErrAuthentication) {
				t.Fatalf("error = %v, want ErrAuthentication", err)
			}
			record := decodeLastLogRecord(t, output.String())
			if record["msg"] != "authentication failure" || record["event"] != "auth_failure" ||
				record["protocol"] != "hasp" || record["reason"] != tc.reason ||
				record["remote_ip"] != "2001:db8::1" {
				t.Fatalf("unexpected failure log: %#v", record)
			}
		})
	}

	t.Run("unknown user with dummy hmac", func(t *testing.T) {
		authenticator := newTestAuthenticator(t, spec, registry, discardLogger(), bytes.NewReader(serverSalt[:]))
		conn := &fakeConn{readBuf: append([]byte{}, unknownHello...)}
		if _, _, err := authenticator.HandshakeIdentity(context.Background(), conn); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("server random source failure", func(t *testing.T) {
		authenticator := newTestAuthenticator(t, spec, registry, discardLogger(), errorReader{err: errors.New("no entropy")})
		conn := &fakeConn{readBuf: append(append([]byte{}, valid...), response[:]...)}
		if _, _, err := authenticator.HandshakeIdentity(context.Background(), conn); err == nil ||
			!strings.Contains(err.Error(), "generate HASP server salt") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("timeout read hello", func(t *testing.T) {
		var output bytes.Buffer
		authenticator := newTestAuthenticator(t, spec, registry, slogJSON(&output), bytes.NewReader(serverSalt[:]))
		conn := &fakeConn{remote: testAddr("192.0.2.1:1"), readErr: timeoutError{}}
		_, _, err := authenticator.HandshakeIdentity(context.Background(), conn)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("error = %v", err)
		}
		record := decodeLastLogRecord(t, output.String())
		if record["reason"] != "frame_timeout" {
			t.Fatalf("reason = %v", record["reason"])
		}
	})

	t.Run("timeout read response", func(t *testing.T) {
		authenticator := newTestAuthenticator(t, spec, registry, discardLogger(), bytes.NewReader(serverSalt[:]))
		conn := &fakeConn{readBuf: append([]byte{}, valid...), readErr: timeoutError{}}
		_, _, err := authenticator.HandshakeIdentity(context.Background(), conn)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("incomplete response", func(t *testing.T) {
		authenticator := newTestAuthenticator(t, spec, registry, discardLogger(), bytes.NewReader(serverSalt[:]))
		conn := &fakeConn{readBuf: append([]byte{}, valid...)}
		_, _, err := authenticator.HandshakeIdentity(context.Background(), conn)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("directory lookup failure", func(t *testing.T) {
		lookupErr := errors.New("database unavailable")
		var output bytes.Buffer
		authenticator := newTestAuthenticator(t, spec, failingDirectory{err: lookupErr}, slogJSON(&output), bytes.NewReader(serverSalt[:]))
		conn := &fakeConn{remote: testAddr("192.0.2.20:1"), readBuf: append([]byte{}, valid...)}
		_, _, err := authenticator.HandshakeIdentity(context.Background(), conn)
		if !errors.Is(err, ErrAuthentication) || !errors.Is(err, lookupErr) {
			t.Fatalf("error = %v", err)
		}
		record := decodeLastLogRecord(t, output.String())
		if record["reason"] != "lookup_failed" || record["remote_ip"] != "192.0.2.20" {
			t.Fatalf("unexpected lookup failure log: %#v", record)
		}
	})

	t.Run("directory lookup canceled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		authenticator := newTestAuthenticator(t, spec, failingDirectory{err: errors.New("database unavailable")}, discardLogger(), bytes.NewReader(serverSalt[:]))
		conn := &fakeConn{readBuf: append([]byte{}, valid...)}
		if _, _, err := authenticator.HandshakeIdentity(ctx, conn); !errors.Is(err, context.Canceled) {
			t.Fatalf("error = %v, want context.Canceled", err)
		}
	})

	t.Run("nil conn and Handshake wrapper error", func(t *testing.T) {
		authenticator := newTestAuthenticator(t, spec, registry, discardLogger(), bytes.NewReader(serverSalt[:]))
		if _, err := authenticator.Handshake(context.Background(), nil); err == nil {
			t.Fatal("expected nil conn error")
		}
	})
}

// TestAuthenticatorDeadlineAndWriteErrors 检查期限设置、写错误与清理期限错误。
func TestAuthenticatorDeadlineAndWriteErrors(t *testing.T) {
	spec := testSpec(t)
	user := testUser(t, spec, "alice", "alice-secret")
	registry := testRegistry(t, spec)
	clientSalt := fillSalt(31)
	serverSalt := fillSalt(32)
	hello := validHello(spec, user, clientSalt)
	response := validResponse(spec, user, clientSalt, serverSalt)
	transcript := append(append([]byte{}, hello...), response[:]...)

	for _, tc := range []struct {
		name    string
		failAt  int
		readBuf []byte
	}{
		{"first deadline", 1, append([]byte{}, hello...)},
		{"challenge deadline", 2, append([]byte{}, hello...)},
		{"response deadline", 3, append([]byte{}, hello...)},
		{"clear deadline", 4, transcript},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs := make([]error, tc.failAt)
			errs[tc.failAt-1] = errors.New("deadline failed")
			authenticator := newTestAuthenticator(t, spec, registry, discardLogger(), bytes.NewReader(serverSalt[:]))
			conn := &fakeConn{setDeadlineErrs: errs, readBuf: append([]byte{}, tc.readBuf...)}
			_, _, err := authenticator.HandshakeIdentity(context.Background(), conn)
			if err == nil {
				t.Fatal("expected deadline error")
			}
			if tc.failAt == 4 && !strings.Contains(err.Error(), "clear HASP auth deadline") {
				t.Fatalf("error = %v", err)
			}
		})
	}

	t.Run("write challenge failure", func(t *testing.T) {
		var output bytes.Buffer
		authenticator := newTestAuthenticator(t, spec, registry, slogJSON(&output), bytes.NewReader(serverSalt[:]))
		conn := &fakeConn{readBuf: append([]byte{}, hello...), writeErrs: []error{errors.New("write failed")}}
		_, _, err := authenticator.HandshakeIdentity(context.Background(), conn)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("error = %v", err)
		}
		record := decodeLastLogRecord(t, output.String())
		if record["reason"] != "write_failed" {
			t.Fatalf("reason = %v", record["reason"])
		}
	})

	t.Run("write challenge timeout", func(t *testing.T) {
		var output bytes.Buffer
		authenticator := newTestAuthenticator(t, spec, registry, slogJSON(&output), bytes.NewReader(serverSalt[:]))
		conn := &fakeConn{readBuf: append([]byte{}, hello...), writeErrs: []error{timeoutError{}}}
		_, _, err := authenticator.HandshakeIdentity(context.Background(), conn)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("error = %v", err)
		}
		record := decodeLastLogRecord(t, output.String())
		if record["reason"] != "frame_timeout" {
			t.Fatalf("reason = %v", record["reason"])
		}
	})

	t.Run("context canceled paths", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		cases := []*fakeConn{
			{readErr: errors.New("closed")},
			{readBuf: append([]byte{}, hello...), writeErrs: []error{errors.New("closed")}},
			{readBuf: append([]byte{}, hello...), readErr: errors.New("closed")},
		}
		for _, conn := range cases {
			authenticator := newTestAuthenticator(t, spec, staticDirectory{user: user}, discardLogger(), bytes.NewReader(serverSalt[:]))
			if _, _, err := authenticator.HandshakeIdentity(ctx, conn); !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want context.Canceled", err)
			}
		}
	})
}

// TestHASPIntegration 检查真实 TCP 上的三消息握手与应用数据转发。
func TestHASPIntegration(t *testing.T) {
	spec := testSpec(t)
	user := testUser(t, spec, "alice", "alice-secret")
	registry := testRegistry(t, spec)
	authenticator := newTestAuthenticator(t, spec, registry, discardLogger(), nil)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		upgraded, err := authenticator.Handshake(context.Background(), conn)
		if err != nil {
			serverDone <- err
			return
		}
		payload := make([]byte, len("ping"))
		if _, err := io.ReadFull(upgraded, payload); err != nil {
			serverDone <- err
			return
		}
		if string(payload) != "ping" {
			serverDone <- errors.New("unexpected payload")
			return
		}
		_, err = upgraded.Write([]byte("pong"))
		serverDone <- err
	}()

	dialer := newTestDialer(t, spec, user, nil)
	conn, err := dialer.DialContext(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("DialContext returned error: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	echo := make([]byte, len("pong"))
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(echo) != "pong" {
		t.Fatalf("echo = %q", echo)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server error: %v", err)
	}
}

// TestDialerValidationAndErrors 检查客户端构造校验、随机源、期限、读写与校验错误。
func TestDialerValidationAndErrors(t *testing.T) {
	spec := testSpec(t)
	user := testUser(t, spec, "alice", "alice-secret")
	base := DialerOptions{
		Hash:                  spec,
		Identity:              user,
		HandshakeTotalTimeout: time.Second,
		StepTimeout:           time.Second,
	}
	cases := []struct {
		name   string
		mutate func(*DialerOptions)
	}{
		{"invalid hash", func(o *DialerOptions) { o.Hash = hashspec.Spec{} }},
		{"empty name", func(o *DialerOptions) { o.Identity = identity.Identity{Secret: []byte("x")} }},
		{"long name", func(o *DialerOptions) {
			o.Identity = identity.Identity{Name: strings.Repeat("a", MaxUserNameLength+1), Secret: []byte("x")}
		}},
		{"invalid utf8 name", func(o *DialerOptions) {
			o.Identity = identity.Identity{Name: string([]byte{0xff}), Secret: []byte("x")}
		}},
		{"empty secret", func(o *DialerOptions) { o.Identity = identity.Identity{Name: "alice"} }},
		{"zero handshake total timeout", func(o *DialerOptions) { o.HandshakeTotalTimeout = 0 }},
		{"zero step timeout", func(o *DialerOptions) { o.StepTimeout = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			options := base
			tc.mutate(&options)
			if _, err := NewDialer(options); err == nil {
				t.Fatal("expected constructor error")
			}
		})
	}
	created, err := NewDialer(base)
	if err != nil {
		t.Fatalf("NewDialer returned error: %v", err)
	}
	if created.baseDialer == nil || created.random == nil {
		t.Fatal("expected default base dialer and random source")
	}

	clientSalt := fillSalt(41)
	serverSalt := fillSalt(42)
	challenge := validChallenge(spec, user, clientSalt, serverSalt)
	badChallenge := challenge
	badChallenge[ChallengeSize-1] ^= 0xff

	t.Run("dial error", func(t *testing.T) {
		dialer := newTestDialer(t, spec, user, bytes.NewReader(clientSalt[:]))
		if _, err := dialer.DialContext(context.Background(), "tcp", "bad-address"); err == nil {
			t.Fatal("expected dial error")
		}
	})

	t.Run("dial then auth failure closes connection", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer listener.Close()
		go func() {
			conn, err := listener.Accept()
			if err == nil {
				_ = conn.Close()
			}
		}()
		dialer := newTestDialer(t, spec, user, errorReader{err: errors.New("no entropy")})
		if _, err := dialer.DialContext(context.Background(), "tcp", listener.Addr().String()); err == nil {
			t.Fatal("expected authentication error")
		}
	})

	t.Run("random error", func(t *testing.T) {
		dialer := newTestDialer(t, spec, user, errorReader{err: errors.New("no entropy")})
		if err := dialer.authenticate(context.Background(), &fakeConn{}); err == nil ||
			!strings.Contains(err.Error(), "generate HASP client salt") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("deadline errors", func(t *testing.T) {
		for failAt := 1; failAt <= 4; failAt++ {
			errs := make([]error, failAt)
			errs[failAt-1] = errors.New("deadline failed")
			conn := &fakeConn{setDeadlineErrs: errs, readBuf: append([]byte{}, challenge[:]...)}
			dialer := newTestDialer(t, spec, user, bytes.NewReader(clientSalt[:]))
			if err := dialer.authenticate(context.Background(), conn); err == nil {
				t.Fatalf("failAt %d: expected deadline error", failAt)
			}
		}
	})

	t.Run("write hello error", func(t *testing.T) {
		conn := &fakeConn{writeErrs: []error{errors.New("write failed")}}
		dialer := newTestDialer(t, spec, user, bytes.NewReader(clientSalt[:]))
		if err := dialer.authenticate(context.Background(), conn); err == nil ||
			!strings.Contains(err.Error(), "write HASP hello") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("read challenge error", func(t *testing.T) {
		conn := &fakeConn{readErr: errors.New("read failed")}
		dialer := newTestDialer(t, spec, user, bytes.NewReader(clientSalt[:]))
		if err := dialer.authenticate(context.Background(), conn); err == nil ||
			!strings.Contains(err.Error(), "read HASP challenge") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("bad server challenge hmac", func(t *testing.T) {
		conn := &fakeConn{readBuf: append([]byte{}, badChallenge[:]...)}
		dialer := newTestDialer(t, spec, user, bytes.NewReader(clientSalt[:]))
		if err := dialer.authenticate(context.Background(), conn); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("error = %v, want ErrAuthentication", err)
		}
	})

	t.Run("write response error", func(t *testing.T) {
		conn := &fakeConn{
			readBuf:   append([]byte{}, challenge[:]...),
			writeErrs: []error{nil, errors.New("write failed")},
		}
		dialer := newTestDialer(t, spec, user, bytes.NewReader(clientSalt[:]))
		if err := dialer.authenticate(context.Background(), conn); err == nil ||
			!strings.Contains(err.Error(), "write HASP response") {
			t.Fatalf("error = %v", err)
		}
	})

	t.Run("context canceled paths", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		cases := []*fakeConn{
			{writeErrs: []error{errors.New("closed")}},
			{readErr: errors.New("closed")},
			{readBuf: append([]byte{}, challenge[:]...), writeErrs: []error{nil, errors.New("closed")}},
		}
		for _, conn := range cases {
			dialer := newTestDialer(t, spec, user, bytes.NewReader(clientSalt[:]))
			if err := dialer.authenticate(ctx, conn); !errors.Is(err, context.Canceled) {
				t.Fatalf("error = %v, want context.Canceled", err)
			}
		}
	})
}

// TestDialerRandomSuccessWithServer 检查随机源生成客户端盐并完成成功握手。
func TestDialerRandomSuccessWithServer(t *testing.T) {
	spec := testSpec(t)
	user := testUser(t, spec, "alice", "alice-secret")
	registry := testRegistry(t, spec)
	authenticator := newTestAuthenticator(t, spec, registry, discardLogger(), nil)
	backend := startHASPTestEcho(t)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		upgraded, err := authenticator.Handshake(context.Background(), conn)
		if err != nil {
			serverDone <- err
			return
		}
		backendConn, err := net.DialTimeout("tcp", backend, time.Second)
		if err != nil {
			serverDone <- err
			return
		}
		defer backendConn.Close()
		go func() {
			_, _ = io.Copy(upgraded, backendConn)
			_ = upgraded.Close()
		}()
		_, _ = io.Copy(backendConn, upgraded)
		serverDone <- nil
	}()

	dialer := newTestDialer(t, spec, user, nil)
	conn, err := dialer.DialContext(context.Background(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("DialContext returned error: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	echo := make([]byte, len("hello"))
	if _, err := io.ReadFull(conn, echo); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(echo, []byte("hello")) {
		t.Fatalf("echo = %q", echo)
	}
	_ = conn.Close()
	if err := <-serverDone; err != nil {
		t.Fatalf("server error: %v", err)
	}
}

// slogJSON 创建输出到指定 writer 的 JSON 日志器。
func slogJSON(w *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// TestHASPProtocolFailurePathsNotRateLimited 检查每次失败都输出 WARN 日志。
func TestHASPProtocolFailurePathsNotRateLimited(t *testing.T) {
	spec := testSpec(t)
	user := testUser(t, spec, "alice", "alice-secret")
	registry := testRegistry(t, spec)
	clientSalt := fillSalt(51)
	serverSalt := fillSalt(52)
	hello := validHello(spec, user, clientSalt)
	badHello := hello
	badHello[0] ^= 0xff

	var output bytes.Buffer
	authenticator := newTestAuthenticator(t, spec, registry, slogJSON(&output), bytes.NewReader(serverSalt[:]))
	const attempts = 5
	for i := 0; i < attempts; i++ {
		conn := &fakeConn{readBuf: append([]byte{}, badHello...)}
		_, _, err := authenticator.HandshakeIdentity(context.Background(), conn)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("attempt %d error = %v", i, err)
		}
	}
	count := 0
	for _, line := range strings.Split(strings.TrimSpace(output.String()), "\n") {
		if strings.Contains(line, `"msg":"authentication failure"`) {
			count++
		}
	}
	if count != attempts {
		t.Fatalf("failure log count = %d, want %d", count, attempts)
	}
}

// TestAuthFailureReasonIncludesValidUserBadMAC 检查合法用户错误 HELLO MAC 的失败日志。
func TestAuthFailureReasonIncludesValidUserBadMAC(t *testing.T) {
	spec := testSpec(t)
	user := testUser(t, spec, "alice", "alice-secret")
	registry := testRegistry(t, spec)
	hello := validHello(spec, user, fillSalt(61))
	hello[SaltSize] ^= 0xff

	serverSalt := fillSalt(62)
	var output bytes.Buffer
	authenticator := newTestAuthenticator(t, spec, registry, slogJSON(&output), bytes.NewReader(serverSalt[:]))
	conn := &fakeConn{remote: testAddr("192.0.2.99:1"), readBuf: append([]byte{}, hello...)}
	_, _, err := authenticator.HandshakeIdentity(context.Background(), conn)
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("error = %v", err)
	}
	record := decodeLastLogRecord(t, output.String())
	if record["reason"] != "bad_hmac" || record["remote_ip"] != "192.0.2.99" {
		t.Fatalf("unexpected log record: %#v", record)
	}
}
