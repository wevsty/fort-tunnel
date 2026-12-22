package asp

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/identity"
	"fort-tunnel/internal/netutil"
	"fort-tunnel/internal/ttlcache"
)

const (
	// 认证失败原因，作为 fail2ban 日志的稳定字段输出。
	reasonFrameIncomplete = "frame_incomplete"
	reasonFrameTimeout    = "frame_timeout"
	reasonUnknownUser     = "unknown_user"
	reasonBadHMAC         = "bad_hmac"
	reasonTimestamp       = "timestamp_out_of_window"
	reasonReplayAttack    = "replay_attack"
)

// ErrAuthentication 表示服务端认证失败。
var ErrAuthentication = errors.New("authentication failed")

// AuthenticatorOptions 配置服务端 ASP 认证器。
type AuthenticatorOptions struct {
	Hash                  hashspec.Spec
	Registry              *identity.Registry
	Protocol              string
	AllowedTimeOffset     time.Duration
	Capacity              int
	HandshakeTotalTimeout time.Duration
	Logger                *slog.Logger
	Now                   func() time.Time
}

// Authenticator 实现服务端 ASP 认证，并满足 tunnel.ConnHandshaker。
type Authenticator struct {
	hash                  hashspec.Spec
	registry              *identity.Registry
	protocol              string
	allowedTimeOffset     time.Duration
	HandshakeTotalTimeout time.Duration
	logger                *slog.Logger
	now                   func() time.Time
	replayCache           *ttlcache.Cache[[SaltSize]byte, struct{}]
	// dummySecret 仅用于未知用户时执行等价 HMAC，抹平用户名存在性的时序差异，不参与真实认证。
	dummySecret []byte
}

// NewAuthenticator 创建服务端认证器。
func NewAuthenticator(options AuthenticatorOptions) (*Authenticator, error) {
	if !options.Hash.Valid() {
		return nil, fmt.Errorf("invalid hash spec")
	}
	if options.Registry == nil {
		return nil, fmt.Errorf("user registry is nil")
	}
	switch options.Protocol {
	case "asp", "asptls":
	default:
		return nil, fmt.Errorf("invalid protocol %q", options.Protocol)
	}
	if options.AllowedTimeOffset <= 0 {
		return nil, fmt.Errorf("allowed time offset must be positive")
	}
	if options.HandshakeTotalTimeout <= 0 {
		return nil, fmt.Errorf("handshake total timeout must be positive")
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	if options.Now == nil {
		options.Now = time.Now
	}

	// 未显式配置容量时使用默认值，保持直接调用本包时的兼容行为。
	capacity := options.Capacity
	if capacity <= 0 {
		capacity = DefaultReplayCacheCapacity
	}

	replayCache, err := ttlcache.New[[SaltSize]byte, struct{}](ttlcache.Options{
		TTL:      replayTTLMultiplier * options.AllowedTimeOffset,
		Capacity: capacity,
		Now:      options.Now,
	})
	if err != nil {
		// AllowedTimeOffset 已校验为正数，TTL 不会非法；保留该分支防止上游校验被移除。
		return nil, fmt.Errorf("create replay cache: %w", err)
	}

	return &Authenticator{
		hash:                  options.Hash,
		registry:              options.Registry,
		protocol:              options.Protocol,
		allowedTimeOffset:     options.AllowedTimeOffset,
		HandshakeTotalTimeout: options.HandshakeTotalTimeout,
		logger:                options.Logger,
		now:                   options.Now,
		replayCache:           replayCache,
		dummySecret:           identity.NewDummySecret(options.Hash),
	}, nil
}

// Handshake 读取认证帧并完成 ASP 认证。
// 成功时返回原始连接并清除认证读截止时间；失败时由调用方关闭连接。
func (a *Authenticator) Handshake(ctx context.Context, conn net.Conn) (net.Conn, error) {
	upgraded, _, err := a.HandshakeIdentity(ctx, conn)
	return upgraded, err
}

// HandshakeIdentity 在完成认证的同时返回用户身份，供 ASPTLS 派生 TLS 证书。
func (a *Authenticator) HandshakeIdentity(ctx context.Context, conn net.Conn) (net.Conn, identity.Identity, error) {
	if conn == nil {
		return nil, identity.Identity{}, fmt.Errorf("connection is nil")
	}

	if err := conn.SetReadDeadline(time.Now().Add(a.HandshakeTotalTimeout)); err != nil {
		return nil, identity.Identity{}, fmt.Errorf("set ASP auth deadline: %w", err)
	}

	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stop()

	var raw [AuthFrameSize]byte
	if _, err := io.ReadFull(conn, raw[:]); err != nil {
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

	frame := decodeAuthFrame(raw)

	user, ok := a.registry.Lookup(frame.userID)
	publicMessage := buildPublicMessage(frame.salt, frame.timestamp, frame.userID)

	// 未知用户也使用 dummySecret 执行同样的 HMAC 与比较，避免通过响应时间枚举用户名。
	secret := user.Secret
	if !ok {
		secret = a.dummySecret
	}
	expected := computeAuthHMAC(a.hash, secret, publicMessage)
	macOK := hmac.Equal(expected[:], frame.authHMAC[:])

	if !ok {
		a.logFailure(ctx, conn, reasonUnknownUser)
		return nil, identity.Identity{}, fmt.Errorf("%w: %s", ErrAuthentication, reasonUnknownUser)
	}

	if !macOK {
		a.logFailure(ctx, conn, reasonBadHMAC)
		return nil, identity.Identity{}, fmt.Errorf("%w: %s", ErrAuthentication, reasonBadHMAC)
	}

	now := a.now()
	if !timestampWithin(frame.timestamp, now, a.allowedTimeOffset) {
		a.logFailure(ctx, conn, reasonTimestamp)
		return nil, identity.Identity{}, fmt.Errorf("%w: %s", ErrAuthentication, reasonTimestamp)
	}

	if !a.replayCache.AddIfAbsent(frame.salt, struct{}{}) {
		a.logFailure(ctx, conn, reasonReplayAttack)
		return nil, identity.Identity{}, fmt.Errorf("%w: %w", ErrAuthentication, ErrReplay)
	}

	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, identity.Identity{}, fmt.Errorf("clear ASP auth deadline: %w", err)
	}

	a.logger.DebugContext(ctx, "asp authentication success",
		"user", user.Name,
		"remote_ip", netutil.RemoteIP(conn.RemoteAddr()),
		"protocol", a.protocol,
	)
	return conn, user, nil
}

// logFailure 输出 fail2ban 可解析的认证失败日志。
func (a *Authenticator) logFailure(ctx context.Context, conn net.Conn, reason string) {
	a.logger.WarnContext(ctx, "authentication failure",
		"event", "auth_failure",
		"remote_ip", netutil.RemoteIP(conn.RemoteAddr()),
		"protocol", a.protocol,
		"reason", reason,
	)
}

// timestampWithin 检查时间戳是否落在 ALLOWED_TIME_OFFSET 窗口内。
func timestampWithin(timestamp uint64, now time.Time, allowedTimeOffset time.Duration) bool {
	// 非正数窗口视为无效，同时保证后续转换到 uint64 安全。
	if allowedTimeOffset <= 0 {
		return false
	}
	nowUnix := now.Unix()
	if nowUnix < 0 {
		return false
	}
	offsetSeconds := uint64(allowedTimeOffset / time.Second)
	nowValue := uint64(nowUnix)
	if timestamp >= nowValue {
		return timestamp-nowValue <= offsetSeconds
	}
	return nowValue-timestamp <= offsetSeconds
}
