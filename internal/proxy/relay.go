package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// relayBufferSize 是单次双向复制使用的缓冲区大小。
const relayBufferSize = 32 * 1024

// ErrIdleTimeout 表示双向转发在 idleTimeout 内没有任何数据流动。
var ErrIdleTimeout = errors.New("relay idle timeout")

// Relay 在 a、b 之间执行双向复制，并在返回前关闭两端连接。
// idleTimeout 为 0 表示禁用空闲超时；ctx 取消会立即关闭两端连接并返回 ctx.Err()。
// 任一方向读到 EOF 时对写入端执行半关闭，另一个方向继续转发，直到也读到 EOF。
func Relay(ctx context.Context, a, b net.Conn, idleTimeout time.Duration) error {
	var idle *idleTracker
	if idleTimeout > 0 {
		idle = newIdleTracker(idleTimeout, a, b)
		idle.touch()
	}

	// ctx 取消时关闭两端连接，唤醒可能阻塞在 Read/Write 上的复制协程。
	stop := context.AfterFunc(ctx, func() {
		closeConn(a)
		closeConn(b)
	})
	defer stop()

	results := make(chan error, 2)
	go func() {
		results <- copyConn(b, a, idle)
	}()
	go func() {
		results <- copyConn(a, b, idle)
	}()

	firstErr := <-results
	if firstErr != nil {
		// 任一方向出错时立即关闭两端，避免另一方向无限等待。
		closeConn(a)
		closeConn(b)
	}
	secondErr := <-results

	closeConn(a)
	closeConn(b)

	if err := ctx.Err(); err != nil {
		return err
	}
	if errors.Is(firstErr, ErrIdleTimeout) || errors.Is(secondErr, ErrIdleTimeout) {
		return ErrIdleTimeout
	}
	if firstErr != nil {
		return firstErr
	}
	return secondErr
}

// copyConn 把 src 的数据复制到 dst；成功读到 EOF 时对 dst 半关闭。
func copyConn(dst, src net.Conn, idle *idleTracker) error {
	buffer := make([]byte, relayBufferSize)
	for {
		n, readErr := src.Read(buffer)
		if n > 0 {
			if _, err := dst.Write(buffer[:n]); err != nil {
				return fmt.Errorf("relay write: %w", err)
			}
			if idle != nil {
				idle.touch()
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				closeWrite(dst)
				return nil
			}
			if isTimeout(readErr) {
				return ErrIdleTimeout
			}
			return fmt.Errorf("relay read: %w", readErr)
		}
		if idle != nil {
			idle.touch()
		}
	}
}

// closeWriter 抽象支持半关闭的 net.Conn，例如 *net.TCPConn 与 *tls.Conn。
type closeWriter interface {
	CloseWrite() error
}

// closeWrite 在连接支持半关闭时关闭写方向，让对端读到 EOF。
func closeWrite(conn net.Conn) {
	if writer, ok := conn.(closeWriter); ok {
		_ = writer.CloseWrite()
	}
}

// isTimeout 判断错误是否来自读截止时间。
func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// closeConn 关闭连接并忽略重复关闭产生的错误。
func closeConn(conn net.Conn) {
	if conn != nil {
		_ = conn.Close()
	}
}

// idleTracker 通过在每次数据活动后同时刷新两端读截止时间，
// 因此任意方向有流量都会重新计算双向空闲时间。
type idleTracker struct {
	timeout time.Duration
	conns   [2]net.Conn
}

// newIdleTracker 创建双向空闲计时器。
func newIdleTracker(timeout time.Duration, a, b net.Conn) *idleTracker {
	return &idleTracker{timeout: timeout, conns: [2]net.Conn{a, b}}
}

// touch 刷新两端连接的读截止时间。
func (t *idleTracker) touch() {
	deadline := time.Now().Add(t.timeout)
	for _, conn := range t.conns {
		_ = conn.SetReadDeadline(deadline)
	}
}
