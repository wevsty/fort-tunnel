package ttlcache

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// fakeClock 提供可控的测试时间。
type fakeClock struct {
	now time.Time
}

// Now 返回当前测试时间。
func (c *fakeClock) Now() time.Time {
	return c.now
}

// Advance 推进测试时间。
func (c *fakeClock) Advance(d time.Duration) {
	c.now = c.now.Add(d)
}

// newTestCache 创建使用 fakeClock 的字符串缓存。
func newTestCache[V any](t *testing.T, ttl time.Duration, capacity int) (*Cache[string, V], *fakeClock) {
	t.Helper()

	clock := &fakeClock{now: time.Unix(1700000000, 0)}
	cache, err := New[string, V](Options{TTL: ttl, Capacity: capacity, Now: clock.Now})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	return cache, clock
}

// TestNewRejectsNonPositiveTTL 检查非正数 TTL 被拒绝。
func TestNewRejectsNonPositiveTTL(t *testing.T) {
	for _, ttl := range []time.Duration{0, -time.Second} {
		cache, err := New[string, int](Options{TTL: ttl, Capacity: 1})
		if !errors.Is(err, ErrInvalidTTL) {
			t.Fatalf("ttl %v: error = %v, want ErrInvalidTTL", ttl, err)
		}
		if cache != nil {
			t.Fatalf("ttl %v: cache = %v, want nil", ttl, cache)
		}
	}
}

// TestNewClampsCapacity 检查容量小于 1 时按 1 处理。
func TestNewClampsCapacity(t *testing.T) {
	cache, clock := newTestCache[int](t, time.Hour, 0)
	_ = clock

	if !cache.AddIfAbsent("first", 1) {
		t.Fatal("first AddIfAbsent = false, want true")
	}
	if !cache.AddIfAbsent("second", 2) {
		t.Fatal("second AddIfAbsent = false, want true")
	}

	if _, ok := cache.Get("first"); ok {
		t.Fatal("first should have been evicted with capacity 1")
	}
	if value, ok := cache.Get("second"); !ok || value != 2 {
		t.Fatalf("second = %v, %v, want 2, true", value, ok)
	}
	if got := cache.Len(); got != 1 {
		t.Fatalf("Len = %d, want 1", got)
	}
}

// TestNewDefaultClock 检查未提供时钟时使用系统时间。
func TestNewDefaultClock(t *testing.T) {
	cache, err := New[string, int](Options{TTL: time.Hour, Capacity: 1})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	cache.Set("key", 7)
	if value, ok := cache.Get("key"); !ok || value != 7 {
		t.Fatalf("Get = %v, %v, want 7, true", value, ok)
	}
}

// TestGetMissing 检查读取不存在的键。
func TestGetMissing(t *testing.T) {
	cache, _ := newTestCache[int](t, time.Hour, 4)
	if value, ok := cache.Get("missing"); ok || value != 0 {
		t.Fatalf("Get = %v, %v, want 0, false", value, ok)
	}
}

// TestSetAndGet 检查写入后可以读取。
func TestSetAndGet(t *testing.T) {
	cache, _ := newTestCache[int](t, time.Hour, 4)
	cache.Set("key", 1)
	cache.Set("other", 2)

	if value, ok := cache.Get("key"); !ok || value != 1 {
		t.Fatalf("Get key = %v, %v, want 1, true", value, ok)
	}
	if value, ok := cache.Get("other"); !ok || value != 2 {
		t.Fatalf("Get other = %v, %v, want 2, true", value, ok)
	}
	if got := cache.Len(); got != 2 {
		t.Fatalf("Len = %d, want 2", got)
	}
}

// TestGetExpiresEntry 检查条目在 TTL 之后过期并被删除。
func TestGetExpiresEntry(t *testing.T) {
	cache, clock := newTestCache[int](t, time.Minute, 4)
	cache.Set("key", 1)
	clock.Advance(time.Minute)

	if value, ok := cache.Get("key"); ok || value != 0 {
		t.Fatalf("Get = %v, %v, want 0, false", value, ok)
	}
	if got := cache.Len(); got != 0 {
		t.Fatalf("Len = %d, want 0", got)
	}
}

// TestSetRefreshesTTL 检查重复 Set 会刷新值（TTL 由后续用例覆盖）。
func TestSetRefreshesValue(t *testing.T) {
	cache, clock := newTestCache[int](t, time.Minute, 4)
	cache.Set("key", 1)
	clock.Advance(30 * time.Second)
	cache.Set("key", 2)
	clock.Advance(50 * time.Second)

	if value, ok := cache.Get("key"); !ok || value != 2 {
		t.Fatalf("Get = %v, %v, want 2, true", value, ok)
	}
}

// TestSetKeepsInsertionOrder 检查重复 Set 不改变插入顺序。
func TestSetKeepsInsertionOrder(t *testing.T) {
	cache, _ := newTestCache[int](t, time.Hour, 2)
	cache.Set("first", 1)
	cache.Set("second", 2)
	cache.Set("first", 3)
	cache.Set("third", 4)

	if _, ok := cache.Get("first"); ok {
		t.Fatal("first should have been evicted as the oldest insertion")
	}
	if value, ok := cache.Get("second"); !ok || value != 2 {
		t.Fatalf("second = %v, %v, want 2, true", value, ok)
	}
	if value, ok := cache.Get("third"); !ok || value != 4 {
		t.Fatalf("third = %v, %v, want 4, true", value, ok)
	}
}

// TestSetExpiredEntryReinsertsAtBack 检查过期条目被 Set 时按新插入处理。
func TestSetExpiredEntryReinsertsAtBack(t *testing.T) {
	cache, clock := newTestCache[int](t, time.Minute, 2)
	cache.Set("first", 1)
	cache.Set("second", 2)
	clock.Advance(61 * time.Second)

	cache.Set("first", 3)
	cache.Set("third", 4)

	if value, ok := cache.Get("first"); !ok || value != 3 {
		t.Fatalf("first = %v, %v, want 3, true", value, ok)
	}
	if _, ok := cache.Get("second"); ok {
		t.Fatal("second should have been evicted")
	}
	if value, ok := cache.Get("third"); !ok || value != 4 {
		t.Fatalf("third = %v, %v, want 4, true", value, ok)
	}
}

// TestAddIfAbsent 检查原子写入与重复拒绝。
func TestAddIfAbsent(t *testing.T) {
	cache, clock := newTestCache[int](t, time.Minute, 4)

	if !cache.AddIfAbsent("key", 1) {
		t.Fatal("first AddIfAbsent = false, want true")
	}
	if cache.AddIfAbsent("key", 2) {
		t.Fatal("second AddIfAbsent = true, want false")
	}
	if value, ok := cache.Get("key"); !ok || value != 1 {
		t.Fatalf("Get = %v, %v, want 1, true", value, ok)
	}

	clock.Advance(time.Minute)
	if !cache.AddIfAbsent("key", 3) {
		t.Fatal("AddIfAbsent after expiry = false, want true")
	}
	if value, ok := cache.Get("key"); !ok || value != 3 {
		t.Fatalf("Get after expiry = %v, %v, want 3, true", value, ok)
	}
}

// TestAddIfAbsentConcurrent 检查并发写入同一键只有一个成功。
func TestAddIfAbsentConcurrent(t *testing.T) {
	cache, _ := newTestCache[int](t, time.Hour, 64)

	const workers = 64
	results := make(chan bool, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- cache.AddIfAbsent("key", 1)
		}()
	}
	wg.Wait()
	close(results)

	successes := 0
	for ok := range results {
		if ok {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successes = %d, want 1", successes)
	}
	if got := cache.Len(); got != 1 {
		t.Fatalf("Len = %d, want 1", got)
	}
}

// TestEvictsOldest 检查容量满时淘汰最旧条目。
func TestEvictsOldest(t *testing.T) {
	cache, _ := newTestCache[int](t, time.Hour, 2)
	cache.Set("first", 1)
	cache.Set("second", 2)
	cache.Set("third", 3)

	if _, ok := cache.Get("first"); ok {
		t.Fatal("first should have been evicted")
	}
	if _, ok := cache.Get("second"); !ok {
		t.Fatal("second should still be cached")
	}
	if _, ok := cache.Get("third"); !ok {
		t.Fatal("third should still be cached")
	}
}

// TestDelete 检查删除语义，包括已过期条目。
func TestDelete(t *testing.T) {
	cache, clock := newTestCache[int](t, time.Minute, 4)

	if cache.Delete("missing") {
		t.Fatal("Delete missing = true, want false")
	}

	cache.Set("key", 1)
	if !cache.Delete("key") {
		t.Fatal("Delete existing = false, want true")
	}
	if cache.Delete("key") {
		t.Fatal("second Delete = true, want false")
	}

	cache.Set("expired", 2)
	clock.Advance(time.Minute)
	if !cache.Delete("expired") {
		t.Fatal("Delete expired = false, want true")
	}
	if got := cache.Len(); got != 0 {
		t.Fatalf("Len = %d, want 0", got)
	}
}

// TestLenPurgesExpired 检查 Len 不统计已过期条目。
func TestLenPurgesExpired(t *testing.T) {
	cache, clock := newTestCache[int](t, time.Minute, 4)
	cache.Set("first", 1)
	cache.Set("second", 2)
	clock.Advance(time.Minute)

	if got := cache.Len(); got != 0 {
		t.Fatalf("Len = %d, want 0", got)
	}
}

// TestClear 检查清空缓存。
func TestClear(t *testing.T) {
	cache, _ := newTestCache[int](t, time.Hour, 4)
	cache.Set("first", 1)
	cache.Set("second", 2)
	cache.Clear()

	if got := cache.Len(); got != 0 {
		t.Fatalf("Len = %d, want 0", got)
	}
	if _, ok := cache.Get("first"); ok {
		t.Fatal("Get after Clear = true, want false")
	}

	cache.Clear()
}

// TestPurge 检查只清理已过期条目。
func TestPurge(t *testing.T) {
	cache, clock := newTestCache[int](t, time.Minute, 4)
	cache.Set("expired", 1)
	clock.Advance(30 * time.Second)
	cache.Set("live", 2)
	clock.Advance(31 * time.Second)

	if removed := cache.Purge(); removed != 1 {
		t.Fatalf("Purge = %d, want 1", removed)
	}
	if _, ok := cache.Get("expired"); ok {
		t.Fatal("expired entry should have been purged")
	}
	if value, ok := cache.Get("live"); !ok || value != 2 {
		t.Fatalf("live = %v, %v, want 2, true", value, ok)
	}
	if removed := cache.Purge(); removed != 0 {
		t.Fatalf("second Purge = %d, want 0", removed)
	}
}

// TestRange 检查遍历顺序、提前停止与过期跳过。
func TestRange(t *testing.T) {
	cache, clock := newTestCache[int](t, time.Minute, 4)
	cache.Set("first", 1)
	cache.Set("second", 2)
	cache.Set("third", 3)

	var keys []string
	cache.Range(func(key string, _ int) bool {
		keys = append(keys, key)
		return true
	})
	if len(keys) != 3 || keys[0] != "first" || keys[1] != "second" || keys[2] != "third" {
		t.Fatalf("keys = %v, want [first second third]", keys)
	}

	keys = keys[:0]
	cache.Range(func(key string, _ int) bool {
		keys = append(keys, key)
		return len(keys) < 2
	})
	if len(keys) != 2 || keys[0] != "first" || keys[1] != "second" {
		t.Fatalf("keys = %v, want [first second]", keys)
	}

	clock.Advance(30 * time.Second)
	cache.Set("live", 4)
	clock.Advance(31 * time.Second)
	keys = keys[:0]
	cache.Range(func(key string, _ int) bool {
		keys = append(keys, key)
		return true
	})
	if len(keys) != 1 || keys[0] != "live" {
		t.Fatalf("keys = %v, want [live]", keys)
	}
}

// TestRangeEmpty 检查空缓存不触发回调。
func TestRangeEmpty(t *testing.T) {
	cache, _ := newTestCache[int](t, time.Hour, 4)
	called := false
	cache.Range(func(string, int) bool {
		called = true
		return true
	})
	if called {
		t.Fatal("Range on empty cache called callback")
	}
}
