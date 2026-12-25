package hasp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/identity"
	"fort-tunnel/internal/netutil"
)

const (
	// 认证失败原因，作为 fail2ban 日志的稳定字段输出。
	reasonFrameIncomplete = "frame_incomplete"
	reasonFrameTimeout    = "frame_timeout"
	reasonInvalidFrame    = "invalid_frame"
	reasonUnknownUser     = "unknown_user"
	reasonLookupFailed    = "lookup_failed"
	reasonBadHMAC         = "bad_hmac"
	reasonWriteFailed     = "write_failed"
)

// ErrAuthentication 表示 HASP 认证失败。
var ErrAuthentication = errors.New("authentication failed")

// UserDirectory 按 USER_NAME 查询用户身份，便于后续替换为数据库等动态用户源。
type UserDirectory interface {
	LookupByName(ctx context.Context, userName string) (identity.Identity, bool, error)
}

// AuthenticatorOptions 配置服务端 HASP 认证器。
type AuthenticatorOptions struct {
	Hash                  hashspec.Spec
	Directory             UserDirectory
	Protocol              string
	HandshakeTotalTimeout time.Duration
	StepTimeout           time.Duration
	Logger                *slog.Logger
	Random                io.Reader
}

// Authenticator 实现服务端 HASP 认证，并满足 tunnel.ConnHandshaker。
type Authenticator struct {
	hash                  hashspec.Spec
	directory             UserDirectory
	protocol              string
	HandshakeTotalTimeout time.Duration
	stepTimeout           time.Duration
	logger                *slog.Logger
	random                io.Reader
	// dummySecret 仅用于未知用户时执行等价 HMAC，抹平用户名存在性的时序差异，不参与真实认证。
	dummySecret []byte
}

// NewAuthenticator 创建服务端 HASP 认证器。
func NewAuthenticator(options AuthenticatorOptions) (*Authenticator, error) {
	if !options.Hash.Valid() {
		return nil, fmt.Errorf("invalid hash spec")
	}
	if options.Directory == nil {
		return nil, fmt.Errorf("user directory is nil")
	}
	switch options.Protocol {
	case "hasp", "hasptls":
	default:
		return nil, fmt.Errorf("invalid protocol %q", options.Protocol)
	}
	if options.HandshakeTotalTimeout <= 0 {
		return nil, fmt.Errorf("handshake total timeout must be positive")
	}
	if options.StepTimeout <= 0 {
		return nil, fmt.Errorf("step timeout must be positive")
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	if options.Random == nil {
		options.Random = rand.Reader
	}

	return &Authenticator{
		hash:                  options.Hash,
		directory:             options.Directory,
		protocol:              options.Protocol,
		HandshakeTotalTimeout: options.HandshakeTotalTimeout,
		stepTimeout:           options.StepTimeout,
		logger:                options.Logger,
		random:                options.Random,
		dummySecret:           identity.NewDummySecret(options.Hash),
	}, nil
}

// Handshake 读取 HELLO/发送 CHALLENGE/验证 RESPONSE 并完成 HASP 认证。
func (a *Authenticator) Handshake(ctx context.Context, conn net.Conn) (net.Conn, error) {
	upgraded, _, err := a.HandshakeIdentity(ctx, conn)
	return upgraded, err
}

// HandshakeIdentity 在完成认证的同时返回用户身份，供 HASPTLS 派生 TLS 证书。
func (a *Authenticator) HandshakeIdentity(ctx context.Context, conn net.Conn) (net.Conn, identity.Identity, error) {
	if conn == nil {
		return nil, identity.Identity{}, fmt.Errorf("connection is nil")
	}

	overall := time.Now().Add(a.HandshakeTotalTimeout)
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stop()

	if err := conn.SetDeadline(stepDeadline(overall, a.stepTimeout)); err != nil {
		return nil, identity.Identity{}, fmt.Errorf("set HASP auth deadline: %w", err)
	}

	hello, err := readHello(conn)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, identity.Identity{}, ctxErr
		}
		reason := reasonFrameIncomplete
		if netutil.IsTimeout(err) {
			reason = reasonFrameTimeout
		}
		if errors.Is(err, errInvalidHello) {
			reason = reasonInvalidFrame
		}
		a.logFailure(ctx, conn, reason)
		return nil, identity.Identity{}, fmt.Errorf("%w: %s", ErrAuthentication, reason)
	}

	lookupCtx, cancelLookup := context.WithDeadline(ctx, stepDeadline(overall, a.stepTimeout))
	user, ok, err := a.directory.LookupByName(lookupCtx, hello.userName)
	cancelLookup()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, identity.Identity{}, ctxErr
		}
		a.logFailure(ctx, conn, reasonLookupFailed)
		return nil, identity.Identity{}, fmt.Errorf("%w: %s: %w", ErrAuthentication, reasonLookupFailed, err)
	}

	// 未知用户也使用 dummySecret 执行同样的 HMAC 与比较，避免通过响应时间枚举用户名。
	secret := user.Secret
	if !ok {
		secret = a.dummySecret
	}
	expectedHello := computeHelloHMAC(a.hash, secret, hello.salt, hello.userName)
	helloOK := hmac.Equal(expectedHello[:], hello.hmac[:])

	if !ok {
		a.logFailure(ctx, conn, reasonUnknownUser)
		return nil, identity.Identity{}, fmt.Errorf("%w: %s", ErrAuthentication, reasonUnknownUser)
	}
	if !helloOK {
		a.logFailure(ctx, conn, reasonBadHMAC)
		return nil, identity.Identity{}, fmt.Errorf("%w: %s", ErrAuthentication, reasonBadHMAC)
	}

	var serverSalt [SaltSize]byte
	if _, err := io.ReadFull(a.random, serverSalt[:]); err != nil {
		return nil, identity.Identity{}, fmt.Errorf("generate HASP server salt: %w", err)
	}

	challenge := assembleChallenge(
		serverSalt,
		computeChallengeHMAC(a.hash, user.Secret, hello.salt, serverSalt, hello.userName),
	)
	if err := conn.SetDeadline(stepDeadline(overall, a.stepTimeout)); err != nil {
		return nil, identity.Identity{}, fmt.Errorf("set HASP auth deadline: %w", err)
	}
	if err := netutil.WriteFull(conn, challenge[:]); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, identity.Identity{}, ctxErr
		}
		reason := reasonWriteFailed
		if netutil.IsTimeout(err) {
			reason = reasonFrameTimeout
		}
		a.logFailure(ctx, conn, reason)
		return nil, identity.Identity{}, fmt.Errorf("%w: %s", ErrAuthentication, reason)
	}

	if err := conn.SetDeadline(stepDeadline(overall, a.stepTimeout)); err != nil {
		return nil, identity.Identity{}, fmt.Errorf("set HASP auth deadline: %w", err)
	}
	var rawResponse [ResponseSize]byte
	if _, err := io.ReadFull(conn, rawResponse[:]); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, identity.Identity{}, ctxErr
		}
		reason := reasonFrameIncomplete
		if netutil.IsTimeout(err) {
			reason = reasonFrameTimeout
		}
		a.logFailure(ctx, conn, reason)
		return nil, identity.Identity{}, fmt.Errorf("%w: %s", ErrAuthentication, reason)
	}

	expectedResponse := computeResponseHMAC(a.hash, user.Secret, hello.salt, serverSalt, hello.userName)
	if !hmac.Equal(expectedResponse[:], rawResponse[:]) {
		a.logFailure(ctx, conn, reasonBadHMAC)
		return nil, identity.Identity{}, fmt.Errorf("%w: %s", ErrAuthentication, reasonBadHMAC)
	}

	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, identity.Identity{}, fmt.Errorf("clear HASP auth deadline: %w", err)
	}

	a.logger.DebugContext(ctx, "hasp authentication success",
		"user", user.Name,
		"remote_ip", netutil.RemoteIP(conn.RemoteAddr()),
		"protocol", a.protocol,
	)
	return conn, user, nil
}

// logFailure 输出 fail2ban 可解析的 HASP 认证失败日志。
func (a *Authenticator) logFailure(ctx context.Context, conn net.Conn, reason string) {
	a.logger.WarnContext(ctx, "authentication failure",
		"event", "auth_failure",
		"remote_ip", netutil.RemoteIP(conn.RemoteAddr()),
		"protocol", a.protocol,
		"reason", reason,
	)
}

// stepDeadline 返回单步期限与总期限中更早的一个。
func stepDeadline(overall time.Time, stepTimeout time.Duration) time.Time {
	deadline := time.Now().Add(stepTimeout)
	if deadline.Before(overall) {
		return deadline
	}
	return overall
}
