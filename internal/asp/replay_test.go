package asp

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// testSalt 生成可区分的测试 salt。
func testSalt(seed byte) [SaltSize]byte {
	var salt [SaltSize]byte
	for i := range salt {
		salt[i] = seed
	}
	return salt
}

// TestReplayCacheRejectsDuplicate 检查 TTL 内重复 salt 被拒绝。
func TestReplayCacheRejectsDuplicate(t *testing.T) {
	cache := newReplayCache(2*time.Minute, DefaultReplayCapacity)
	now := time.Unix(1700000000, 0)
	salt := testSalt(1)

	if err := cache.checkAndAdd(salt, now); err != nil {
		t.Fatalf("first checkAndAdd returned error: %v", err)
	}
	if err := cache.checkAndAdd(salt, now.Add(time.Minute)); !errors.Is(err, ErrReplay) {
		t.Fatalf("duplicate checkAndAdd = %v, want ErrReplay", err)
	}
}

// TestReplayCacheAllowsAfterExpiry 检查 TTL 过期后同一 salt 可以再次写入。
func TestReplayCacheAllowsAfterExpiry(t *testing.T) {
	ttl := time.Minute
	cache := newReplayCache(ttl, DefaultReplayCapacity)
	now := time.Unix(1700000000, 0)
	salt := testSalt(2)

	if err := cache.checkAndAdd(salt, now); err != nil {
		t.Fatalf("first checkAndAdd returned error: %v", err)
	}
	if err := cache.checkAndAdd(salt, now.Add(ttl+time.Second)); err != nil {
		t.Fatalf("checkAndAdd after expiry returned error: %v", err)
	}
}

// TestReplayCacheEvictsOldest 检查容量满时淘汰最久记录。
func TestReplayCacheEvictsOldest(t *testing.T) {
	cache := newReplayCache(time.Hour, 2)
	now := time.Unix(1700000000, 0)
	first := testSalt(1)
	second := testSalt(2)
	third := testSalt(3)

	if err := cache.checkAndAdd(first, now); err != nil {
		t.Fatalf("add first: %v", err)
	}
	if err := cache.checkAndAdd(second, now); err != nil {
		t.Fatalf("add second: %v", err)
	}
	if err := cache.checkAndAdd(third, now); err != nil {
		t.Fatalf("add third: %v", err)
	}

	if err := cache.checkAndAdd(second, now); !errors.Is(err, ErrReplay) {
		t.Fatalf("second salt should still be cached, got %v", err)
	}
	if err := cache.checkAndAdd(first, now); err != nil {
		t.Fatalf("oldest salt should have been evicted, got %v", err)
	}
}

// TestReplayCacheConcurrent 检查并发检查同一 salt 只有一个成功。
func TestReplayCacheConcurrent(t *testing.T) {
	cache := newReplayCache(time.Hour, DefaultReplayCapacity)
	now := time.Unix(1700000000, 0)
	salt := testSalt(9)

	const workers = 64
	results := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- cache.checkAndAdd(salt, now)
		}()
	}
	wg.Wait()
	close(results)

	successes := 0
	replays := 0
	for err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrReplay):
			replays++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("successes = %d, want 1", successes)
	}
	if replays != workers-1 {
		t.Fatalf("replays = %d, want %d", replays, workers-1)
	}
}
