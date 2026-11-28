package asp

import (
	"container/list"
	"errors"
	"sync"
	"time"
)

const (
	// DefaultReplayCapacity 是重放缓存默认容量上限。
	DefaultReplayCapacity = 65536
	// replayTTLMultiplier 决定重放缓存 TTL 相对 ACCEPT_TIME 的倍数。
	replayTTLMultiplier = 2
)

// ErrReplay 表示 RANDOM_SALT 在有效期内重复出现。
var ErrReplay = errors.New("asp replay detected")

// replayEntry 是重放缓存中的一个 salt 记录。
type replayEntry struct {
	salt    [SaltSize]byte
	expires time.Time
}

// replayCache 保存认证成功后的 RANDOM_SALT。
// 容量满时淘汰最久记录；所有检查与写入在同一临界区内完成。
type replayCache struct {
	mu       sync.Mutex
	ttl      time.Duration
	capacity int
	entries  map[[SaltSize]byte]*list.Element
	order    *list.List
}

// newReplayCache 创建重放缓存。
func newReplayCache(ttl time.Duration, capacity int) *replayCache {
	if capacity < 1 {
		capacity = 1
	}
	return &replayCache{
		ttl:      ttl,
		capacity: capacity,
		entries:  make(map[[SaltSize]byte]*list.Element, capacity),
		order:    list.New(),
	}
}

// checkAndAdd 原子地检查并写入 salt。
// salt 在 TTL 内重复出现时返回 ErrReplay。
func (c *replayCache) checkAndAdd(salt [SaltSize]byte, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if element, exists := c.entries[salt]; exists {
		entry := element.Value.(*replayEntry)
		if now.Before(entry.expires) {
			return ErrReplay
		}
		delete(c.entries, salt)
		c.order.Remove(element)
	}

	for c.order.Len() >= c.capacity {
		oldest := c.order.Front()
		if oldest == nil {
			break
		}
		entry := oldest.Value.(*replayEntry)
		delete(c.entries, entry.salt)
		c.order.Remove(oldest)
	}

	entry := &replayEntry{
		salt:    salt,
		expires: now.Add(c.ttl),
	}
	c.entries[salt] = c.order.PushBack(entry)
	return nil
}
