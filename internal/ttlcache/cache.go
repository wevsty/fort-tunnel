// Package ttlcache 提供带 TTL 与容量上限的并发安全泛型缓存。
package ttlcache

import (
	"container/list"
	"errors"
	"sync"
	"time"
)

// ErrInvalidTTL 表示构造缓存时 TTL 不是正数。
var ErrInvalidTTL = errors.New("ttl must be positive")

// Options 配置缓存。
type Options struct {
	// TTL 是每个条目的存活时间，必须为正数。
	TTL time.Duration
	// Capacity 是条目数上限；小于 1 时按 1 处理。
	Capacity int
	// Now 返回当前时间；为空时使用 time.Now。
	Now func() time.Time
}

// entry 是缓存中的一个条目。
type entry[K comparable, V any] struct {
	key     K
	value   V
	expires time.Time
}

// Cache 是带 TTL 与容量上限的并发安全缓存。
// 容量满时按插入顺序淘汰最旧条目；零值不可用，必须通过 New 创建。
type Cache[K comparable, V any] struct {
	mu       sync.Mutex
	ttl      time.Duration
	capacity int
	now      func() time.Time
	entries  map[K]*list.Element
	order    *list.List
}

// New 创建缓存。
// TTL 非正数时返回 ErrInvalidTTL；Capacity 小于 1 时按 1 处理。
func New[K comparable, V any](options Options) (*Cache[K, V], error) {
	if options.TTL <= 0 {
		return nil, ErrInvalidTTL
	}
	capacity := options.Capacity
	if capacity < 1 {
		capacity = 1
	}
	now := options.Now
	if now == nil {
		now = time.Now
	}
	return &Cache[K, V]{
		ttl:      options.TTL,
		capacity: capacity,
		now:      now,
		entries:  make(map[K]*list.Element, capacity),
		order:    list.New(),
	}, nil
}

// Get 返回键对应的未过期值；条目已过期时删除并返回 false。
func (c *Cache[K, V]) Get(key K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var zero V
	element, ok := c.entries[key]
	if !ok {
		return zero, false
	}
	item := element.Value.(*entry[K, V])
	if !c.now().Before(item.expires) {
		c.remove(element)
		return zero, false
	}
	return item.value, true
}

// Set 写入或更新键值并刷新过期时间。
// 已存在且未过期的条目保持原有插入顺序；已过期条目按新插入处理。
func (c *Cache[K, V]) Set(key K, value V) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	if element, ok := c.entries[key]; ok {
		item := element.Value.(*entry[K, V])
		if now.Before(item.expires) {
			item.value = value
			item.expires = now.Add(c.ttl)
			return
		}
		c.remove(element)
	}

	c.evictIfFull()
	item := &entry[K, V]{key: key, value: value, expires: now.Add(c.ttl)}
	c.entries[key] = c.order.PushBack(item)
}

// AddIfAbsent 在键不存在或已过期时原子地写入并返回 true；
// 键存在且未过期时返回 false，不修改原值。
// 检查与写入在同一临界区内完成，并发调用同一键只有一个成功。
func (c *Cache[K, V]) AddIfAbsent(key K, value V) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	if element, ok := c.entries[key]; ok {
		item := element.Value.(*entry[K, V])
		if now.Before(item.expires) {
			return false
		}
		c.remove(element)
	}

	c.evictIfFull()
	item := &entry[K, V]{key: key, value: value, expires: now.Add(c.ttl)}
	c.entries[key] = c.order.PushBack(item)
	return true
}

// Delete 删除键并报告该键是否存在，包括已过期但尚未清理的条目。
func (c *Cache[K, V]) Delete(key K) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	element, ok := c.entries[key]
	if !ok {
		return false
	}
	c.remove(element)
	return true
}

// Len 返回未过期条目数量，并顺带删除已过期条目。
func (c *Cache[K, V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.purgeLocked()
	return c.order.Len()
}

// Clear 删除所有条目。
func (c *Cache[K, V]) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.entries = make(map[K]*list.Element, c.capacity)
	c.order.Init()
}

// Purge 删除所有已过期条目并返回删除数量。
func (c *Cache[K, V]) Purge() int {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.purgeLocked()
}

// Range 按插入顺序遍历未过期条目。
// 回调返回 false 时停止遍历；回调在持有锁时执行，不得调用 Cache 的其他方法。
func (c *Cache[K, V]) Range(fn func(key K, value V) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	for element := c.order.Front(); element != nil; element = element.Next() {
		item := element.Value.(*entry[K, V])
		if !now.Before(item.expires) {
			continue
		}
		if !fn(item.key, item.value) {
			return
		}
	}
}

// evictIfFull 在容量已满时按插入顺序淘汰最旧条目。
// capacity 至少为 1，因此 order 非空时 Front 一定存在。
func (c *Cache[K, V]) evictIfFull() {
	for c.order.Len() >= c.capacity {
		c.remove(c.order.Front())
	}
}

// purgeLocked 删除所有已过期条目并返回删除数量。
// 刷新过的条目可能不在队首，因此需要扫描全部条目。
func (c *Cache[K, V]) purgeLocked() int {
	now := c.now()
	removed := 0
	for element := c.order.Front(); element != nil; {
		next := element.Next()
		item := element.Value.(*entry[K, V])
		if !now.Before(item.expires) {
			c.remove(element)
			removed++
		}
		element = next
	}
	return removed
}

// remove 从映射和顺序表中删除条目。
func (c *Cache[K, V]) remove(element *list.Element) {
	item := element.Value.(*entry[K, V])
	delete(c.entries, item.key)
	c.order.Remove(element)
}
