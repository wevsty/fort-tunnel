package asp

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"fort-tunnel/internal/ttlcache"
)

const (
	// 认证失败原因，作为 fail2ban 日志的稳定字段输出。
	reasonFrameIncomplete = "frame_incomplete"
	reasonFrameTimeout    = "frame_timeout"
	reasonUnknownUser     = "unknown_user"
	reasonBadMAC          = "bad_mac"
	reasonTimestamp       = "timestamp_out_of_window"
	reasonReplayAttack    = "replay_attack"
)

// ErrAuthentication 表示 ASP 服务端认证失败。
var ErrAuthentication = errors.New("asp authentication failed")

// AuthenticatorOptions 配置服务端 ASP 认证器。
type AuthenticatorOptions struct {
	Hash        HashSpec
	Registry    *Registry
	Protocol    string
	AcceptTime  time.Duration
	Capacity    int
	AuthTimeout time.Duration
	Logger      *slog.Logger
	Now         func() time.Time
}

// Authenticator 实现服务端 ASP 认证，并满足 tunnel.ConnHandshaker。
type Authenticator struct {
	hash        HashSpec
	registry    *Registry
	protocol    string
	acceptTime  time.Duration
	authTimeout time.Duration
	logger      *slog.Logger
	now         func() time.Time
	replayCache *ttlcache.Cache[[SaltSize]byte, struct{}]
}

// NewAuthenticator 创建服务端认证器。
func NewAuthenticator(options AuthenticatorOptions) (*Authenticator, error) {
	if options.Hash.New == nil || options.Hash.Size < AuthHashSize {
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
	if options.AcceptTime <= 0 {
		return nil, fmt.Errorf("accept time must be positive")
	}
	if options.AuthTimeout <= 0 {
		return nil, fmt.Errorf("auth timeout must be positive")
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
		TTL:      replayTTLMultiplier * options.AcceptTime,
		Capacity: capacity,
		Now:      options.Now,
	})
	if err != nil {
		// AcceptTime 已校验为正数，TTL 不会非法；保留该分支防止上游校验被移除。
		return nil, fmt.Errorf("create replay cache: %w", err)
	}

	return &Authenticator{
		hash:        options.Hash,
		registry:    options.Registry,
		protocol:    options.Protocol,
		acceptTime:  options.AcceptTime,
		authTimeout: options.AuthTimeout,
		logger:      options.Logger,
		now:         options.Now,
		replayCache: replayCache,
	}, nil
}

// Handshake 读取认证帧并完成 ASP 认证。
// 成功时返回原始连接并清除认证读截止时间；失败时由调用方关闭连接。
func (a *Authenticator) Handshake(ctx context.Context, conn net.Conn) (net.Conn, error) {
	upgraded, _, err := a.HandshakeIdentity(ctx, conn)
	return upgraded, err
}

// HandshakeIdentity 在完成认证的同时返回用户身份，供 ASPTLS 派生 TLS 证书。
func (a *Authenticator) HandshakeIdentity(ctx context.Context, conn net.Conn) (net.Conn, Identity, error) {
	if conn == nil {
		return nil, Identity{}, fmt.Errorf("connection is nil")
	}

	if err := conn.SetReadDeadline(time.Now().Add(a.authTimeout)); err != nil {
		return nil, Identity{}, fmt.Errorf("set ASP auth deadline: %w", err)
	}

	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stop()

	var raw [DataFrameSize]byte
	if _, err := io.ReadFull(conn, raw[:]); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, Identity{}, ctxErr
		}
		reason := reasonFrameIncomplete
		if isTimeoutError(err) {
			reason = reasonFrameTimeout
		}
		a.logFailure(ctx, conn, reason)
		return nil, Identity{}, fmt.Errorf("%w: %s", ErrAuthentication, reason)
	}

	frame := decodeDataFrame(raw)

	identity, ok := a.registry.Lookup(frame.userID)
	if !ok {
		a.logFailure(ctx, conn, reasonUnknownUser)
		return nil, Identity{}, fmt.Errorf("%w: %s", ErrAuthentication, reasonUnknownUser)
	}

	publicMessage := buildPublicMessage(frame.salt, frame.timestamp, frame.userID)
	expected := computeAuthHash(a.hash, identity.Secret, publicMessage)
	if !hmac.Equal(expected[:], frame.authHash[:]) {
		a.logFailure(ctx, conn, reasonBadMAC)
		return nil, Identity{}, fmt.Errorf("%w: %s", ErrAuthentication, reasonBadMAC)
	}

	now := a.now()
	if !timestampWithin(frame.timestamp, now, a.acceptTime) {
		a.logFailure(ctx, conn, reasonTimestamp)
		return nil, Identity{}, fmt.Errorf("%w: %s", ErrAuthentication, reasonTimestamp)
	}

	if !a.replayCache.AddIfAbsent(frame.salt, struct{}{}) {
		a.logFailure(ctx, conn, reasonReplayAttack)
		return nil, Identity{}, fmt.Errorf("%w: %w", ErrAuthentication, ErrReplay)
	}

	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, Identity{}, fmt.Errorf("clear ASP auth deadline: %w", err)
	}

	a.logger.DebugContext(ctx, "asp authentication success",
		"user", identity.Name,
		"remote_ip", remoteIP(conn.RemoteAddr()),
		"protocol", a.protocol,
	)
	return conn, identity, nil
}

// logFailure 输出 fail2ban 可解析的认证失败日志。
func (a *Authenticator) logFailure(ctx context.Context, conn net.Conn, reason string) {
	a.logger.WarnContext(ctx, "asp authentication failure",
		"event", "auth_failure",
		"remote_ip", remoteIP(conn.RemoteAddr()),
		"protocol", a.protocol,
		"reason", reason,
	)
}

// timestampWithin 检查时间戳是否落在 ACCEPT_TIME 窗口内。
func timestampWithin(timestamp uint64, now time.Time, acceptTime time.Duration) bool {
	// 非正数窗口视为无效，同时保证后续转换到 uint64 安全。
	if acceptTime <= 0 {
		return false
	}
	nowUnix := now.Unix()
	if nowUnix < 0 {
		return false
	}
	acceptSeconds := uint64(acceptTime / time.Second)
	nowValue := uint64(nowUnix)
	if timestamp >= nowValue {
		return timestamp-nowValue <= acceptSeconds
	}
	return nowValue-timestamp <= acceptSeconds
}

// isTimeoutError 判断错误是否来自读/写截止时间。
func isTimeoutError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// remoteIP 返回裸 IP；IPv4-mapped IPv6 会先归一化为 IPv4。
func remoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	text := addr.String()
	host, _, err := net.SplitHostPort(text)
	if err != nil {
		return text
	}
	parsed, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	return parsed.Unmap().WithZone("").String()
}
