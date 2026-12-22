package asp

import (
	"errors"
	"math"
)

const (
	// DefaultReplayCacheCapacity 是重放缓存默认容量上限。
	DefaultReplayCacheCapacity = 65536
	// replayTTLMultiplier 决定重放缓存 TTL 相对 ALLOWED_TIME_OFFSET 的倍数。
	replayTTLMultiplier = 2

	// ReplayCacheEntryBytes 是重放缓存满载时单条目的保守内存估算，
	// 包含 map 桶预留、条目结构与分配器对齐；实测约 304 字节，向上取整留出余量。
	ReplayCacheEntryBytes = 384
)

// ReplayCacheMemoryBudget 是重放缓存容量的告警预算，默认按 256 MiB 计算。
// 超过预算只输出启动警告，不拒绝启动：容量过小反而会缩短重放防护窗口。
const ReplayCacheMemoryBudget int64 = 256 << 20

// ErrReplay 表示检测到重放攻击。
var ErrReplay = errors.New("replay attack detected")

// ReplayCacheMemoryEstimate 估算重放缓存满载时的内存占用。
// 非正数容量返回 0；乘法溢出时饱和到 math.MaxInt64，避免回绕成负数而漏掉告警。
func ReplayCacheMemoryEstimate(capacity int) int64 {
	if capacity <= 0 {
		return 0
	}
	if int64(capacity) > math.MaxInt64/ReplayCacheEntryBytes {
		return math.MaxInt64
	}
	return int64(capacity) * ReplayCacheEntryBytes
}
