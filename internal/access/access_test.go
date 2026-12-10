package access

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// discardLogger 返回丢弃全部输出的日志器。
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestMatcher 检查 IPv4、IPv6、CIDR 和 IPv4-mapped IPv6 匹配。
func TestMatcher(t *testing.T) {
	prefixes, err := ParseList([]string{"192.0.2.0/24", "2001:db8::1"})
	if err != nil {
		t.Fatalf("ParseList returned error: %v", err)
	}
	matcher := NewMatcher(prefixes)
	if matcher == nil {
		t.Fatal("matcher is nil")
	}

	cases := []struct {
		addr string
		want bool
	}{
		{"192.0.2.1", true},
		{"192.0.2.255", true},
		{"192.0.3.1", false},
		{"2001:db8::1", true},
		{"2001:db8::2", false},
		{"::ffff:192.0.2.1", true},
	}
	for _, tc := range cases {
		addr := netip.MustParseAddr(tc.addr)
		if got := matcher.Contains(addr); got != tc.want {
			t.Fatalf("Contains(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

// TestParseEntry 检查单 IP 与 IPv4-mapped 前缀归一化。
func TestParseEntry(t *testing.T) {
	prefix, err := ParseEntry("::ffff:192.0.2.1")
	if err != nil {
		t.Fatalf("ParseEntry returned error: %v", err)
	}
	if prefix.String() != "192.0.2.1/32" {
		t.Fatalf("mapped address prefix = %v", prefix)
	}

	prefix, err = ParseEntry("::ffff:192.0.2.0/120")
	if err != nil {
		t.Fatalf("ParseEntry returned error: %v", err)
	}
	if prefix.String() != "192.0.2.0/24" {
		t.Fatalf("mapped CIDR prefix = %v", prefix)
	}
}

// TestParseListRejectsInvalidEntries 检查非法条目。
func TestParseListRejectsInvalidEntries(t *testing.T) {
	cases := []string{"not-an-ip", "", "::ffff:0:0/80"}
	for _, value := range cases {
		if _, err := ParseEntry(value); err == nil {
			t.Fatalf("expected error for %q", value)
		}
	}

	if _, err := ParseList([]string{"192.0.2.1", "not-an-ip"}); err == nil {
		t.Fatal("expected ParseList to propagate entry error")
	}
}

// TestNewMatcherNormalizesMappedPrefix 检查直接传入的 IPv4-mapped 前缀会被归一化。
func TestNewMatcherNormalizesMappedPrefix(t *testing.T) {
	mapped := netip.MustParsePrefix("::ffff:192.0.2.0/120")
	matcher := NewMatcher([]netip.Prefix{mapped})
	if matcher == nil {
		t.Fatal("matcher is nil")
	}
	if !matcher.Contains(netip.MustParseAddr("192.0.2.5")) {
		t.Fatal("mapped prefix should match normalized IPv4 address")
	}
}

// TestNewMatcherEmpty 检查空列表返回 nil 匹配器。
func TestNewMatcherEmpty(t *testing.T) {
	if matcher := NewMatcher(nil); matcher != nil {
		t.Fatal("empty matcher should be nil")
	}
	var matcher *Matcher
	if matcher.Contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("nil matcher should not match")
	}
}

// TestLoadBlacklist 检查启动加载、注释、空行和坏行跳过。
func TestLoadBlacklist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "block.txt")
	content := "# comment\n\n192.0.2.1\n2001:db8::/32\nnot-an-ip\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	blacklist, err := LoadBlacklist(path, discardLogger())
	if err != nil {
		t.Fatalf("LoadBlacklist returned error: %v", err)
	}
	if !blacklist.Contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("expected IPv4 to be blacklisted")
	}
	if !blacklist.Contains(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("expected IPv6 to be blacklisted")
	}
	if blacklist.Contains(netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("unexpected IPv4 match")
	}
}

// TestLoadBlacklistErrors 检查缺失、空文件和无有效条目。
func TestLoadBlacklistErrors(t *testing.T) {
	if _, err := LoadBlacklist(filepath.Join(t.TempDir(), "missing.txt"), discardLogger()); err == nil {
		t.Fatal("expected missing file error")
	}

	path := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(path, []byte("# comment\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBlacklist(path, discardLogger()); err == nil {
		t.Fatal("expected empty blacklist error")
	}

	if err := os.WriteFile(path, []byte("not-an-ip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBlacklist(path, discardLogger()); err == nil {
		t.Fatal("expected no valid entries error")
	}

	if err := os.WriteFile(path, []byte(strings.Repeat("a", 1024*1024+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBlacklist(path, discardLogger()); err == nil {
		t.Fatal("expected scanner read error")
	}
}

// TestNilMatcherAndBlacklist 检查 nil 接收者与 nil 日志器。
func TestNilMatcherAndBlacklist(t *testing.T) {
	var blacklist *Blacklist
	if blacklist.Contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("nil blacklist should not match")
	}
	blacklist.Run(context.Background(), time.Second, nil)

	path := filepath.Join(t.TempDir(), "block.txt")
	if err := os.WriteFile(path, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadBlacklist(path, nil)
	if err != nil {
		t.Fatalf("LoadBlacklist with nil logger returned error: %v", err)
	}
	if err := loaded.Reload(nil); err != nil {
		t.Fatalf("Reload with nil logger returned error: %v", err)
	}
}

// TestBlacklistReload 检查原子替换、空快照保留和读取失败保留旧快照。
func TestBlacklistReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "block.txt")
	if err := os.WriteFile(path, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	blacklist, err := LoadBlacklist(path, discardLogger())
	if err != nil {
		t.Fatalf("LoadBlacklist returned error: %v", err)
	}

	if err := os.WriteFile(path, []byte("198.51.100.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := blacklist.Reload(discardLogger()); err != nil {
		t.Fatalf("Reload returned error: %v", err)
	}
	if blacklist.Contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("old snapshot should be replaced")
	}
	if !blacklist.Contains(netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("new snapshot should be active")
	}

	if err := os.WriteFile(path, []byte("# empty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := blacklist.Reload(discardLogger()); !errors.Is(err, ErrNoEntries) {
		t.Fatalf("Reload empty = %v, want ErrNoEntries", err)
	}
	if !blacklist.Contains(netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("empty reload must keep previous snapshot")
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := blacklist.Reload(discardLogger()); err == nil {
		t.Fatal("expected reload read error")
	}
	if !blacklist.Contains(netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("failed reload must keep previous snapshot")
	}
}

// TestBlacklistRunStopsOnContext 检查重载协程受 ctx 控制。
func TestBlacklistRunStopsOnContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "block.txt")
	if err := os.WriteFile(path, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	blacklist, err := LoadBlacklist(path, discardLogger())
	if err != nil {
		t.Fatalf("LoadBlacklist returned error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		blacklist.Run(ctx, 10*time.Millisecond, discardLogger())
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reload goroutine did not stop")
	}
}

// TestBlacklistRunTicker 检查周期重载会按间隔触发。
func TestBlacklistRunTicker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "block.txt")
	if err := os.WriteFile(path, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	blacklist, err := LoadBlacklist(path, discardLogger())
	if err != nil {
		t.Fatalf("LoadBlacklist returned error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		blacklist.Run(ctx, 5*time.Millisecond, discardLogger())
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reload goroutine did not stop")
	}
}

// TestBlacklistReloadOnceBranches 检查周期重载的两类失败日志分支。
func TestBlacklistReloadOnceBranches(t *testing.T) {
	path := filepath.Join(t.TempDir(), "block.txt")
	if err := os.WriteFile(path, []byte("192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	blacklist, err := LoadBlacklist(path, discardLogger())
	if err != nil {
		t.Fatalf("LoadBlacklist returned error: %v", err)
	}

	if err := os.WriteFile(path, []byte("# empty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	blacklist.reloadOnce(discardLogger())

	blacklist.path = filepath.Join(t.TempDir(), "missing.txt")
	blacklist.reloadOnce(discardLogger())

	if !blacklist.Contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("failed reload must keep previous snapshot")
	}
}
