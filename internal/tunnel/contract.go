package tunnel

import (
	"context"
	"net"
)

// ConnDialer 是客户端侧拨号契约，形态贴近 net.Dialer。
// 实现可以在 DialContext 返回前完成 ASP/ASPTLS 认证与握手。
type ConnDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// ConnListener 是服务端监听契约，仅作为 net.Listener 包装器存在。
// 认证不得在 Accept 内同步完成，避免慢客户端阻塞 accept 循环。
type ConnListener interface {
	net.Listener
}

// ConnHandshaker 在独立 goroutine 中把 Accept 得到的原始连接升级为可用连接。
// ASP 用它完成认证，ASPTLS 可以组合认证与 TLS 握手，透明 TLS 用它终止 TLS。
// 失败时由调用方关闭原始连接；成功时返回的连接负责关闭底层连接。
type ConnHandshaker interface {
	Handshake(ctx context.Context, conn net.Conn) (net.Conn, error)
}

// AdmissionController 控制新连接准入并记录认证失败。
type AdmissionController interface {
	Admit(remote net.Addr, expectAuth bool) (AdmissionTicket, error)
}

// AdmissionTicket 表示一次已准入连接；Close 必须幂等。
type AdmissionTicket interface {
	AuthSucceeded()
	AuthFailed(reason string)
	Close()
}
