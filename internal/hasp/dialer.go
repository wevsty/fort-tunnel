package hasp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"time"

	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/identity"
	"fort-tunnel/internal/netutil"
	"fort-tunnel/internal/tunnel"
)

// DialerOptions 配置客户端 HASP 拨号器。
type DialerOptions struct {
	BaseDialer            tunnel.ConnDialer
	Hash                  hashspec.Spec
	Identity              identity.Identity
	HandshakeTotalTimeout time.Duration
	StepTimeout           time.Duration
	Random                io.Reader
}

// Dialer 实现客户端 HASP 认证拨号，并满足 tunnel.ConnDialer。
type Dialer struct {
	baseDialer            tunnel.ConnDialer
	hash                  hashspec.Spec
	identity              identity.Identity
	HandshakeTotalTimeout time.Duration
	stepTimeout           time.Duration
	random                io.Reader
}

// NewDialer 创建客户端 HASP 拨号器。
func NewDialer(options DialerOptions) (*Dialer, error) {
	if !options.Hash.Valid() {
		return nil, fmt.Errorf("invalid hash spec")
	}
	if err := validateUserName(options.Identity.Name); err != nil {
		return nil, fmt.Errorf("invalid identity: %w", err)
	}
	if len(options.Identity.Secret) == 0 {
		return nil, fmt.Errorf("invalid identity")
	}
	if options.HandshakeTotalTimeout <= 0 {
		return nil, fmt.Errorf("handshake total timeout must be positive")
	}
	if options.StepTimeout <= 0 {
		return nil, fmt.Errorf("step timeout must be positive")
	}
	if options.BaseDialer == nil {
		options.BaseDialer = &net.Dialer{}
	}
	if options.Random == nil {
		options.Random = rand.Reader
	}

	return &Dialer{
		baseDialer:            options.BaseDialer,
		hash:                  options.Hash,
		identity:              options.Identity,
		HandshakeTotalTimeout: options.HandshakeTotalTimeout,
		stepTimeout:           options.StepTimeout,
		random:                options.Random,
	}, nil
}

// DialContext 拨号并完成 HASP 三消息双向认证，写完 RESPONSE 立即返回连接。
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

// authenticate 生成 HELLO、校验 CHALLENGE 并发送 RESPONSE；调用方负责在失败时关闭连接。
func (d *Dialer) authenticate(ctx context.Context, conn net.Conn) error {
	overall := time.Now().Add(d.HandshakeTotalTimeout)
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stop()

	if err := conn.SetDeadline(stepDeadline(overall, d.stepTimeout)); err != nil {
		return fmt.Errorf("set HASP auth deadline: %w", err)
	}

	var clientSalt [SaltSize]byte
	if _, err := io.ReadFull(d.random, clientSalt[:]); err != nil {
		return fmt.Errorf("generate HASP client salt: %w", err)
	}

	helloMAC := computeHelloHMAC(d.hash, d.identity.Secret, clientSalt, d.identity.Name)
	hello := assembleHello(clientSalt, d.identity.Name, helloMAC)
	if err := netutil.WriteFull(conn, hello); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("write HASP hello: %w", err)
	}

	if err := conn.SetDeadline(stepDeadline(overall, d.stepTimeout)); err != nil {
		return fmt.Errorf("set HASP auth deadline: %w", err)
	}
	var rawChallenge [ChallengeSize]byte
	if _, err := io.ReadFull(conn, rawChallenge[:]); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("read HASP challenge: %w", err)
	}

	serverChallenge := decodeChallenge(rawChallenge)
	expectedChallenge := computeChallengeHMAC(
		d.hash,
		d.identity.Secret,
		clientSalt,
		serverChallenge.salt,
		d.identity.Name,
	)
	if !hmac.Equal(expectedChallenge[:], serverChallenge.hmac[:]) {
		return fmt.Errorf("%w: server challenge hmac mismatch", ErrAuthentication)
	}

	responseMAC := computeResponseHMAC(
		d.hash,
		d.identity.Secret,
		clientSalt,
		serverChallenge.salt,
		d.identity.Name,
	)
	response := assembleResponse(responseMAC)

	if err := conn.SetDeadline(stepDeadline(overall, d.stepTimeout)); err != nil {
		return fmt.Errorf("set HASP auth deadline: %w", err)
	}
	if err := netutil.WriteFull(conn, response[:]); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return fmt.Errorf("write HASP response: %w", err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear HASP auth deadline: %w", err)
	}
	return nil
}
