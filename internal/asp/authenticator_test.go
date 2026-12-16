package asp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"fort-tunnel/internal/auth"
)

// remoteAddrConn 让测试可以指定对端地址。
type remoteAddrConn struct {
	net.Conn
	remote net.Addr
}

// RemoteAddr 返回测试指定的对端地址。
func (c remoteAddrConn) RemoteAddr() net.Addr {
	return c.remote
}

// aspDiscardLogger 返回丢弃全部输出的日志器。
func aspDiscardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// mustSpec 创建测试用哈希算法。
func mustSpec(t *testing.T, name string) HashSpec {
	t.Helper()
	spec, err := NewHashSpec(name)
	if err != nil {
		t.Fatalf("NewHashSpec returned error: %v", err)
	}
	return spec
}

// mustIdentity 创建测试用用户身份。
func mustIdentity(t *testing.T, spec HashSpec, name, secret string) Identity {
	t.Helper()
	identity, err := NewIdentity(spec, auth.User{Name: name, Secret: secret})
	if err != nil {
		t.Fatalf("NewIdentity returned error: %v", err)
	}
	return identity
}

// mustRegistry 创建测试用注册表。
func mustRegistry(t *testing.T, spec HashSpec, users []auth.User) *Registry {
	t.Helper()
	registry, err := NewRegistry(spec, users)
	if err != nil {
		t.Fatalf("NewRegistry returned error: %v", err)
	}
	return registry
}

// makeFrame 生成指定 salt 与时间戳的合法认证帧。
func makeFrame(spec HashSpec, identity Identity, salt [SaltSize]byte, timestamp uint64) [AuthFrameSize]byte {
	publicMessage := buildPublicMessage(salt, timestamp, identity.UserID)
	authHMAC := computeAuthHMAC(spec, identity.Secret, publicMessage)
	return assembleAuthFrame(salt, timestamp, identity.UserID, authHMAC)
}

// newTestAuthenticator 创建测试用认证器。
func newTestAuthenticator(t *testing.T, spec HashSpec, registry *Registry, now time.Time, timeout time.Duration) *Authenticator {
	t.Helper()
	authenticator, err := NewAuthenticator(AuthenticatorOptions{
		Hash:                  spec,
		Registry:              registry,
		Protocol:              "asp",
		AcceptTime:            60 * time.Second,
		HandshakeTotalTimeout: timeout,
		Logger:                aspDiscardLogger(),
		Now: func() time.Time {
			return now
		},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator returned error: %v", err)
	}
	return authenticator
}

// unixSeconds 把测试时间转换为协议时间戳。
func unixSeconds(t time.Time) uint64 {
	// #nosec G115 -- 测试时间固定为 Unix epoch 之后。
	return uint64(t.Unix())
}

// runHandshake 在本地管道上执行一次认证并返回结果。
func runHandshake(t *testing.T, authenticator *Authenticator, frame [AuthFrameSize]byte) error {
	t.Helper()

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	done := make(chan error, 1)
	go func() {
		_, err := authenticator.Handshake(context.Background(), serverConn)
		done <- err
	}()

	_ = clientConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = clientConn.Write(frame[:])

	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("handshake did not return in time")
		return nil
	}
}

// TestAuthenticatorSuccessKeepsPipelinedData 检查认证帧之后的应用数据不丢失。
func TestAuthenticatorSuccessKeepsPipelinedData(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	registry := mustRegistry(t, spec, []auth.User{{Name: "alice", Secret: "alice-secret"}})
	now := time.Unix(1700000000, 0)
	authenticator := newTestAuthenticator(t, spec, registry, now, time.Second)
	frame := makeFrame(spec, identity, testSalt(1), unixSeconds(now))

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	type result struct {
		payload string
		err     error
	}
	done := make(chan result, 1)
	go func() {
		conn, err := authenticator.Handshake(context.Background(), serverConn)
		if err != nil {
			done <- result{err: err}
			return
		}
		payload := make([]byte, len("hello"))
		_, err = io.ReadFull(conn, payload)
		done <- result{payload: string(payload), err: err}
	}()

	_ = clientConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := clientConn.Write(frame[:]); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	if _, err := clientConn.Write([]byte("hello")); err != nil {
		t.Fatalf("write payload: %v", err)
	}

	select {
	case result := <-done:
		if result.err != nil {
			t.Fatalf("handshake/read error: %v", result.err)
		}
		if result.payload != "hello" {
			t.Fatalf("payload = %q, want hello", result.payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handshake did not return in time")
	}
}

// TestAuthenticatorRejectsInvalidFrames 检查未知用户、错误 MAC 和时间戳超窗。
func TestAuthenticatorRejectsInvalidFrames(t *testing.T) {
	spec := mustSpec(t, "sha3-256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	registry := mustRegistry(t, spec, []auth.User{{Name: "alice", Secret: "alice-secret"}})
	now := time.Unix(1700000000, 0)
	authenticator := newTestAuthenticator(t, spec, registry, now, time.Second)

	valid := makeFrame(spec, identity, testSalt(1), unixSeconds(now))
	badMAC := valid
	badMAC[authHMACOffset] ^= 0xff

	unknown := mustIdentity(t, spec, "bob", "bob-secret")
	unknownFrame := makeFrame(spec, unknown, testSalt(2), unixSeconds(now))

	// 即使攻击者用 dummySecret 算出合法 MAC，未知用户仍必须被拒绝。
	dummySalt := testSalt(5)
	dummyTimestamp := unixSeconds(now)
	dummyMessage := buildPublicMessage(dummySalt, dummyTimestamp, unknown.UserID)
	dummyFrame := assembleAuthFrame(
		dummySalt,
		dummyTimestamp,
		unknown.UserID,
		computeAuthHMAC(spec, authenticator.dummySecret, dummyMessage),
	)

	oldFrame := makeFrame(spec, identity, testSalt(3), unixSeconds(now)-61)
	futureFrame := makeFrame(spec, identity, testSalt(4), unixSeconds(now)+61)

	cases := []struct {
		name  string
		frame [AuthFrameSize]byte
	}{
		{name: "unknown user", frame: unknownFrame},
		{name: "unknown user with dummy mac", frame: dummyFrame},
		{name: "bad mac", frame: badMAC},
		{name: "timestamp too old", frame: oldFrame},
		{name: "timestamp in future", frame: futureFrame},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := runHandshake(t, authenticator, tc.frame)
			if !errors.Is(err, ErrAuthentication) {
				t.Fatalf("handshake error = %v, want ErrAuthentication", err)
			}
		})
	}
}

// TestAuthenticatorRejectsReplay 检查同一 salt 第二次认证被拒绝。
func TestAuthenticatorRejectsReplay(t *testing.T) {
	spec := mustSpec(t, "sha256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	registry := mustRegistry(t, spec, []auth.User{{Name: "alice", Secret: "alice-secret"}})
	now := time.Unix(1700000000, 0)
	authenticator := newTestAuthenticator(t, spec, registry, now, time.Second)
	frame := makeFrame(spec, identity, testSalt(7), unixSeconds(now))

	if err := runHandshake(t, authenticator, frame); err != nil {
		t.Fatalf("first handshake returned error: %v", err)
	}
	err := runHandshake(t, authenticator, frame)
	if !errors.Is(err, ErrAuthentication) || !errors.Is(err, ErrReplay) {
		t.Fatalf("second handshake error = %v, want ErrAuthentication and ErrReplay", err)
	}
}

// TestAuthenticatorHonorsReplayCacheCapacity 检查容量上限可在构造时配置。
func TestAuthenticatorHonorsReplayCacheCapacity(t *testing.T) {
	spec := mustSpec(t, "sha256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	registry := mustRegistry(t, spec, []auth.User{{Name: "alice", Secret: "alice-secret"}})
	now := time.Unix(1700000000, 0)

	authenticator, err := NewAuthenticator(AuthenticatorOptions{
		Hash:                  spec,
		Registry:              registry,
		Protocol:              "asp",
		AcceptTime:            60 * time.Second,
		Capacity:              1,
		HandshakeTotalTimeout: time.Second,
		Logger:                aspDiscardLogger(),
		Now: func() time.Time {
			return now
		},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator returned error: %v", err)
	}

	first := makeFrame(spec, identity, testSalt(31), unixSeconds(now))
	second := makeFrame(spec, identity, testSalt(32), unixSeconds(now))
	if err := runHandshake(t, authenticator, first); err != nil {
		t.Fatalf("first handshake returned error: %v", err)
	}
	if err := runHandshake(t, authenticator, second); err != nil {
		t.Fatalf("second handshake returned error: %v", err)
	}
	// 容量为 1 时 first 已被淘汰，因此可以再次通过。
	if err := runHandshake(t, authenticator, first); err != nil {
		t.Fatalf("evicted salt should be accepted again: %v", err)
	}
}

// TestAuthenticatorLogsReplayAttack 检查重放被拒绝时输出明确的攻击原因字段。
func TestAuthenticatorLogsReplayAttack(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	registry := mustRegistry(t, spec, []auth.User{{Name: "alice", Secret: "alice-secret"}})
	now := time.Unix(1700000000, 0)

	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	authenticator, err := NewAuthenticator(AuthenticatorOptions{
		Hash:                  spec,
		Registry:              registry,
		Protocol:              "asp",
		AcceptTime:            60 * time.Second,
		HandshakeTotalTimeout: time.Second,
		Logger:                logger,
		Now: func() time.Time {
			return now
		},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator returned error: %v", err)
	}

	frame := makeFrame(spec, identity, testSalt(21), unixSeconds(now))
	if err := runHandshake(t, authenticator, frame); err != nil {
		t.Fatalf("first handshake returned error: %v", err)
	}
	if err := runHandshake(t, authenticator, frame); !errors.Is(err, ErrReplay) {
		t.Fatalf("second handshake error = %v, want ErrReplay", err)
	}

	record := decodeLastLogRecord(t, output.String())
	if record["msg"] != "asp authentication failure" {
		t.Fatalf("msg = %v", record["msg"])
	}
	if record["reason"] != "replay_attack" {
		t.Fatalf("reason = %v, want replay_attack", record["reason"])
	}
}

// TestAuthenticatorRejectsShortFrame 检查不足 112 字节的认证帧。
func TestAuthenticatorRejectsShortFrame(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	registry := mustRegistry(t, spec, []auth.User{{Name: "alice", Secret: "alice-secret"}})
	now := time.Unix(1700000000, 0)
	authenticator := newTestAuthenticator(t, spec, registry, now, time.Second)

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	done := make(chan error, 1)
	go func() {
		_, err := authenticator.Handshake(context.Background(), serverConn)
		done <- err
	}()

	if _, err := clientConn.Write([]byte("short")); err != nil {
		t.Fatalf("write short frame: %v", err)
	}
	_ = clientConn.Close()

	select {
	case err := <-done:
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("handshake error = %v, want ErrAuthentication", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handshake did not return in time")
	}
}

// TestAuthenticatorHandshakeTotalTimeout 检查认证超时。
func TestAuthenticatorHandshakeTotalTimeout(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	registry := mustRegistry(t, spec, []auth.User{{Name: "alice", Secret: "alice-secret"}})
	now := time.Unix(1700000000, 0)
	authenticator := newTestAuthenticator(t, spec, registry, now, 50*time.Millisecond)

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	start := time.Now()
	_, err := authenticator.Handshake(context.Background(), serverConn)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("handshake error = %v, want ErrAuthentication", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("handshake total timeout took too long: %v", elapsed)
	}
}

// TestAuthenticatorContextCancel 检查 ctx 取消能打断认证读取。
func TestAuthenticatorContextCancel(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	registry := mustRegistry(t, spec, []auth.User{{Name: "alice", Secret: "alice-secret"}})
	now := time.Unix(1700000000, 0)
	authenticator := newTestAuthenticator(t, spec, registry, now, time.Minute)

	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := authenticator.Handshake(ctx, serverConn)
		done <- err
	}()

	time.Sleep(10 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("handshake error = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("handshake did not return in time")
	}
}

// TestAuthenticatorLogsStableFields 检查失败日志字段和成功日志的用户名映射。
func TestAuthenticatorLogsStableFields(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	registry := mustRegistry(t, spec, []auth.User{{Name: "alice", Secret: "alice-secret"}})
	now := time.Unix(1700000000, 0)

	t.Run("failure", func(t *testing.T) {
		var output bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
		authenticator, err := NewAuthenticator(AuthenticatorOptions{
			Hash:                  spec,
			Registry:              registry,
			Protocol:              "asp",
			AcceptTime:            60 * time.Second,
			HandshakeTotalTimeout: time.Second,
			Logger:                logger,
			Now: func() time.Time {
				return now
			},
		})
		if err != nil {
			t.Fatalf("NewAuthenticator returned error: %v", err)
		}

		frame := makeFrame(spec, identity, testSalt(1), unixSeconds(now))
		frame[authHMACOffset] ^= 0xff

		serverConn, clientConn := net.Pipe()
		defer serverConn.Close()
		defer clientConn.Close()
		remote := remoteAddrConn{
			Conn:   serverConn,
			remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 4567},
		}

		done := make(chan error, 1)
		go func() {
			_, err := authenticator.Handshake(context.Background(), remote)
			done <- err
		}()
		_ = clientConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = clientConn.Write(frame[:])
		<-done

		record := decodeLastLogRecord(t, output.String())
		if record["msg"] != "asp authentication failure" {
			t.Fatalf("msg = %v", record["msg"])
		}
		if record["event"] != "auth_failure" {
			t.Fatalf("event = %v", record["event"])
		}
		if record["remote_ip"] != "192.0.2.10" {
			t.Fatalf("remote_ip = %v", record["remote_ip"])
		}
		if record["protocol"] != "asp" {
			t.Fatalf("protocol = %v", record["protocol"])
		}
		if record["reason"] != "bad_hmac" {
			t.Fatalf("reason = %v", record["reason"])
		}
	})

	t.Run("success", func(t *testing.T) {
		var output bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
		authenticator, err := NewAuthenticator(AuthenticatorOptions{
			Hash:                  spec,
			Registry:              registry,
			Protocol:              "asp",
			AcceptTime:            60 * time.Second,
			HandshakeTotalTimeout: time.Second,
			Logger:                logger,
			Now: func() time.Time {
				return now
			},
		})
		if err != nil {
			t.Fatalf("NewAuthenticator returned error: %v", err)
		}

		frame := makeFrame(spec, identity, testSalt(2), unixSeconds(now))
		serverConn, clientConn := net.Pipe()
		defer serverConn.Close()
		defer clientConn.Close()
		remote := remoteAddrConn{
			Conn:   serverConn,
			remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.11"), Port: 4567},
		}

		done := make(chan error, 1)
		go func() {
			_, err := authenticator.Handshake(context.Background(), remote)
			done <- err
		}()
		_ = clientConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = clientConn.Write(frame[:])
		if err := <-done; err != nil {
			t.Fatalf("handshake returned error: %v", err)
		}

		record := decodeLastLogRecord(t, output.String())
		if record["msg"] != "asp authentication success" {
			t.Fatalf("msg = %v", record["msg"])
		}
		if record["user"] != "alice" {
			t.Fatalf("user = %v", record["user"])
		}
		if record["remote_ip"] != "192.0.2.11" {
			t.Fatalf("remote_ip = %v", record["remote_ip"])
		}
	})
}

// TestAuthenticationFailureLogsAreNotRateLimited 检查每次认证失败都输出日志。
func TestAuthenticationFailureLogsAreNotRateLimited(t *testing.T) {
	spec := mustSpec(t, "blake2b-256")
	identity := mustIdentity(t, spec, "alice", "alice-secret")
	registry := mustRegistry(t, spec, []auth.User{{Name: "alice", Secret: "alice-secret"}})
	now := time.Unix(1700000000, 0)

	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	authenticator, err := NewAuthenticator(AuthenticatorOptions{
		Hash:                  spec,
		Registry:              registry,
		Protocol:              "asp",
		AcceptTime:            60 * time.Second,
		HandshakeTotalTimeout: time.Second,
		Logger:                logger,
		Now: func() time.Time {
			return now
		},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator returned error: %v", err)
	}

	const attempts = 5
	for i := 0; i < attempts; i++ {
		frame := makeFrame(spec, identity, testSalt(byte(i+20)), unixSeconds(now))
		frame[authHMACOffset] ^= 0xff
		if err := runHandshake(t, authenticator, frame); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("attempt %d error = %v", i, err)
		}
	}

	count := 0
	for _, line := range strings.Split(strings.TrimSpace(output.String()), "\n") {
		if strings.Contains(line, `"msg":"asp authentication failure"`) {
			count++
		}
	}
	if count != attempts {
		t.Fatalf("failure log count = %d, want %d", count, attempts)
	}
}

// decodeLastLogRecord 解析最后一行 JSON 日志。
func decodeLastLogRecord(t *testing.T, output string) map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) == 0 || lines[len(lines)-1] == "" {
		t.Fatal("no log output")
	}
	var record map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &record); err != nil {
		t.Fatalf("decode log record: %v", err)
	}
	return record
}
