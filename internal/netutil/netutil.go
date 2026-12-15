package netutil

import (
	"errors"
	"io"
	"net"
	"net/netip"
)

// RemoteIP 返回裸 IP；IPv4-mapped IPv6 会先归一化为 IPv4。
func RemoteIP(addr net.Addr) string {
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

// IsTimeout 判断错误是否来自读/写截止时间。
func IsTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// WriteFull 写满整个缓冲区。
func WriteFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		written, err := w.Write(data)
		if err != nil {
			return err
		}
		data = data[written:]
	}
	return nil
}
