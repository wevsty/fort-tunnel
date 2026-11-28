package asptls

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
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
	if isTimeoutError(err) {
		reason = reasonHandshakeTimeout
	}
	logger.WarnContext(ctx, "tls handshake failure",
		"event", "tls_handshake_failure",
		"remote_ip", remoteIP(conn.RemoteAddr()),
		"protocol", protocol,
		"reason", reason,
	)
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
