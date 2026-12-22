package asp

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/identity"
	"fort-tunnel/internal/netutil"
	"fort-tunnel/internal/tunnel"
)

// DialerOptions 配置客户端 ASP 拨号器。
type DialerOptions struct {
	BaseDialer            tunnel.ConnDialer
	Hash                  hashspec.Spec
	Identity              identity.Identity
	HandshakeTotalTimeout time.Duration
	Now                   func() time.Time
	Random                io.Reader
}

// Dialer 实现客户端 ASP 认证拨号，并满足 tunnel.ConnDialer。
type Dialer struct {
	baseDialer            tunnel.ConnDialer
	hash                  hashspec.Spec
	identity              identity.Identity
	HandshakeTotalTimeout time.Duration
	now                   func() time.Time
	random                io.Reader
}

// NewDialer 创建客户端 ASP 拨号器。
func NewDialer(options DialerOptions) (*Dialer, error) {
	if !options.Hash.Valid() {
		return nil, fmt.Errorf("invalid hash spec")
	}
	if options.Identity.Name == "" || len(options.Identity.Secret) == 0 {
		return nil, fmt.Errorf("invalid identity")
	}
	if options.HandshakeTotalTimeout <= 0 {
		return nil, fmt.Errorf("handshake total timeout must be positive")
	}
	if options.BaseDialer == nil {
		options.BaseDialer = &net.Dialer{}
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Random == nil {
		options.Random = rand.Reader
	}

	return &Dialer{
		baseDialer:            options.BaseDialer,
		hash:                  options.Hash,
		identity:              options.Identity,
		HandshakeTotalTimeout: options.HandshakeTotalTimeout,
		now:                   options.Now,
		random:                options.Random,
	}, nil
}

// DialContext 先拨号，再发送固定长度认证帧，写完立即返回连接。
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := d.baseDialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, fmt.Errorf("dial %q: %w", address, err)
	}

	if err := d.authenticate(ctx, conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// authenticate 生成并写入认证帧；调用方负责在失败时关闭连接。
func (d *Dialer) authenticate(ctx context.Context, conn net.Conn) error {
	var salt [SaltSize]byte
	if _, err := io.ReadFull(d.random, salt[:]); err != nil {
		return fmt.Errorf("generate ASP salt: %w", err)
	}

	now := d.now()
	timestamp := now.Unix()
	if timestamp < 0 {
		return errors.New("system time is before unix epoch")
	}

	publicMessage := buildPublicMessage(salt, uint64(timestamp), d.identity.UserID)
	authHMAC := computeAuthHMAC(d.hash, d.identity.Secret, publicMessage)
	raw := assembleAuthFrame(salt, uint64(timestamp), d.identity.UserID, authHMAC)

	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stop()

	if err := conn.SetWriteDeadline(time.Now().Add(d.HandshakeTotalTimeout)); err != nil {
		return fmt.Errorf("set ASP auth deadline: %w", err)
	}
	if err := netutil.WriteFull(conn, raw[:]); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("write ASP auth frame: %w", err)
	}
	if err := conn.SetWriteDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear ASP auth deadline: %w", err)
	}
	return nil
}
