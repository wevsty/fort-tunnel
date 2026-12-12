package tunnel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"syscall"
	"time"

	"fort-tunnel/internal/proxy"
)

// networkTCP 是当前阶段唯一支持的传输网络。
const networkTCP = "tcp"

const (
	// acceptBackoffMin 是 Accept 临时错误的最小重试间隔。
	acceptBackoffMin = 50 * time.Millisecond
	// acceptBackoffMax 是 Accept 临时错误的最大重试间隔。
	acceptBackoffMax = time.Second
)

// TCPDialer 是纯 TCP 拨号器，实现 ConnDialer。
// Timeout 为 0 时只依赖 ctx 控制拨号超时。
type TCPDialer struct {
	Timeout time.Duration
}

// DialContext 按配置超时拨号目标地址。
func (d TCPDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network == "" {
		network = networkTCP
	}
	dialer := net.Dialer{Timeout: d.Timeout}
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, fmt.Errorf("dial %q: %w", address, err)
	}
	return conn, nil
}

// Listen 创建 TCP 监听器；ctx 只控制监听建立阶段，运行期取消由 Serve 处理。
func Listen(ctx context.Context, address string) (ConnListener, error) {
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(ctx, networkTCP, address)
	if err != nil {
		return nil, fmt.Errorf("listen %q: %w", address, err)
	}
	return listener, nil
}

// ServeOptions 描述一个转发节点的运行参数。
type ServeOptions struct {
	Listener    ConnListener
	Dialer      ConnDialer
	Target      string
	IdleTimeout time.Duration
	Handshaker  ConnHandshaker
	Guard       AdmissionController
	// HandshakeFailureReason 用于记录动态拉黑原因；为空时使用 handshake_failure。
	HandshakeFailureReason string
	Logger                 *slog.Logger
}

// Serve 接受监听器上的连接，为每个连接完成可选握手、拨号 target 并双向转发。
// 服务端模式下 target 是后端服务地址，客户端模式下 target 是上游 fort-tunnel 地址。
// ctx 取消时关闭监听器和所有活动连接，等待处理协程退出后返回 nil。
func Serve(ctx context.Context, options ServeOptions) error {
	if options.Listener == nil {
		return errors.New("tunnel listener is nil")
	}
	if options.Dialer == nil {
		return errors.New("tunnel dialer is nil")
	}
	logger := options.Logger
	if logger == nil {
		logger = slog.Default()
	}

	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// ctx 取消时关闭监听器，唤醒阻塞的 Accept。
	stop := context.AfterFunc(serveCtx, func() {
		_ = options.Listener.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	var acceptErr error
	var backoff time.Duration
	for {
		conn, err := options.Listener.Accept()
		if err != nil {
			if serveCtx.Err() != nil {
				break
			}
			// 文件描述符或内存暂时耗尽时退避重试，避免洪水把进程直接打死。
			if isTemporaryAcceptError(err) {
				backoff = nextAcceptBackoff(backoff)
				logger.WarnContext(serveCtx, "accept failed; retrying",
					"reason", err,
					"backoff", backoff,
				)
				if !waitForRetry(serveCtx, backoff) {
					break
				}
				continue
			}
			acceptErr = fmt.Errorf("accept on %q: %w", options.Listener.Addr().String(), err)
			break
		}
		backoff = 0

		wg.Add(1)
		go func(conn net.Conn) {
			defer wg.Done()
			handle(serveCtx, conn, options, logger)
		}(conn)
	}

	// 先取消派生 ctx，让活动连接上的 Relay 立即收敛，再等待全部处理协程。
	cancel()
	_ = options.Listener.Close()
	wg.Wait()
	return acceptErr
}

// handle 在独立协程中完成单个连接的准入、可选握手、后端拨号与双向转发。
func handle(ctx context.Context, conn net.Conn, options ServeOptions, logger *slog.Logger) {
	// 单个连接的 panic 不得终止整个进程；不输出堆栈，避免参数中的秘密进入日志。
	defer func() {
		if recovered := recover(); recovered != nil {
			logger.ErrorContext(ctx, "connection handler panic",
				"remote", remoteAddress(conn),
				"panic", recovered,
			)
		}
	}()

	current := conn
	defer func() {
		_ = current.Close()
	}()

	var ticket AdmissionTicket
	if options.Guard != nil {
		var err error
		ticket, err = options.Guard.Admit(conn.RemoteAddr(), options.Handshaker != nil)
		if err != nil {
			logger.DebugContext(ctx, "connection admission failed",
				"remote", remoteAddress(conn),
				"reason", err,
			)
			return
		}
		if ticket == nil {
			logger.DebugContext(ctx, "admission controller returned nil ticket",
				"remote", remoteAddress(conn),
			)
			return
		}
		defer ticket.Close()
	}

	if options.Handshaker != nil {
		upgraded, err := options.Handshaker.Handshake(ctx, conn)
		if err != nil {
			if ticket != nil && ctx.Err() == nil {
				reason := options.HandshakeFailureReason
				if reason == "" {
					reason = "handshake_failure"
				}
				ticket.AuthFailed(reason)
			}
			if ctx.Err() == nil {
				// 认证器自身会输出 WARN 级失败日志，这里只保留调试信息。
				logger.DebugContext(ctx, "connection handshake failed",
					"remote", remoteAddress(conn),
					"reason", err,
				)
			}
			return
		}
		if upgraded == nil {
			logger.DebugContext(ctx, "connection handshake returned nil connection",
				"remote", remoteAddress(conn),
			)
			return
		}
		if ticket != nil {
			ticket.AuthSucceeded()
		}
		current = upgraded
	}

	backend, err := options.Dialer.DialContext(ctx, networkTCP, options.Target)
	if err != nil {
		if ctx.Err() == nil {
			logger.WarnContext(ctx, "backend dial failed",
				"remote", remoteAddress(current),
				"target", options.Target,
				"reason", err,
			)
		}
		return
	}

	if err := proxy.Relay(ctx, current, backend, options.IdleTimeout); err != nil && ctx.Err() == nil {
		logger.DebugContext(ctx, "relay finished with error",
			"remote", remoteAddress(current),
			"reason", err,
		)
	}
}

// remoteAddress 返回对端地址，连接异常时返回空字符串。
func remoteAddress(conn net.Conn) string {
	if conn == nil || conn.RemoteAddr() == nil {
		return ""
	}
	return conn.RemoteAddr().String()
}

// isTemporaryAcceptError 判断 Accept 错误是否可以通过退避重试恢复。
// 典型场景是文件描述符、缓冲区或内存暂时耗尽，这类错误不应终止整个服务。
func isTemporaryAcceptError(err error) bool {
	return errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.ENOMEM) ||
		errors.Is(err, syscall.ECONNABORTED)
}

// nextAcceptBackoff 返回下一次重试间隔，按指数增长并封顶。
func nextAcceptBackoff(current time.Duration) time.Duration {
	if current <= 0 {
		return acceptBackoffMin
	}
	next := current * 2
	if next > acceptBackoffMax {
		return acceptBackoffMax
	}
	return next
}

// waitForRetry 等待退避时间；ctx 结束时返回 false。
func waitForRetry(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
