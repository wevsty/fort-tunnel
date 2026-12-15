package tlsupgrade

import (
	"context"
	"log/slog"
	"net"

	"fort-tunnel/internal/netutil"
)

const (
	// reasonHandshakeFailed 是 TLS 握手失败的通用原因。
	reasonHandshakeFailed = "handshake_failed"
	// reasonHandshakeTimeout 是 TLS 握手超时的原因。
	reasonHandshakeTimeout = "handshake_timeout"
)

// logTLSHandshakeFailure 输出 fail2ban 可解析的 TLS 握手失败日志。
func logTLSHandshakeFailure(ctx context.Context, logger *slog.Logger, protocol string, conn net.Conn, err error) {
	reason := reasonHandshakeFailed
	if netutil.IsTimeout(err) {
		reason = reasonHandshakeTimeout
	}
	logger.WarnContext(ctx, "tls handshake failure",
		"event", "tls_handshake_failure",
		"remote_ip", netutil.RemoteIP(conn.RemoteAddr()),
		"protocol", protocol,
		"reason", reason,
	)
}
