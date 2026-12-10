package asp

import "errors"

const (
	// DefaultReplayCacheCapacity 是重放缓存默认容量上限。
	DefaultReplayCacheCapacity = 65536
	// replayTTLMultiplier 决定重放缓存 TTL 相对 ACCEPT_TIME 的倍数。
	replayTTLMultiplier = 2
)

// ErrReplay 表示检测到重放攻击。
var ErrReplay = errors.New("replay attack detected")
