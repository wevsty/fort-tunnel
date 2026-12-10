package access

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// ErrNoEntries 表示重载后的黑名单没有任何有效条目。
var ErrNoEntries = errors.New("blacklist has no valid entries")

// Matcher 保存一组 IP/CIDR，并支持地址匹配。
type Matcher struct {
	prefixes []netip.Prefix
}

// ParseList 解析 IP 或 CIDR 列表；单 IP 按满位前缀处理。
func ParseList(values []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(values))
	for i, value := range values {
		prefix, err := ParseEntry(value)
		if err != nil {
			return nil, fmt.Errorf("entry[%d]: %w", i, err)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

// ParseEntry 解析单个 IP 或 CIDR，并归一化 IPv4-mapped IPv6。
func ParseEntry(value string) (netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return netip.Prefix{}, fmt.Errorf("empty entry")
	}

	if prefix, err := netip.ParsePrefix(value); err == nil {
		return normalizePrefix(prefix)
	}

	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP or CIDR %q", value)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()).Masked(), nil
}

// normalizePrefix 均衡 IPv4-mapped IPv6 前缀，并应用掩码。
func normalizePrefix(prefix netip.Prefix) (netip.Prefix, error) {
	addr := prefix.Addr()
	if addr.Is4In6() {
		if prefix.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("IPv4-mapped prefix %q is too broad", prefix)
		}
		return netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96).Masked(), nil
	}
	return prefix.Masked(), nil
}

// NewMatcher 创建匹配器；空列表返回 nil。
func NewMatcher(prefixes []netip.Prefix) *Matcher {
	if len(prefixes) == 0 {
		return nil
	}
	normalized := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		addr := prefix.Addr()
		if addr.Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(addr.Unmap(), prefix.Bits()-96)
		}
		normalized = append(normalized, prefix.Masked())
	}
	return &Matcher{prefixes: normalized}
}

// Contains 判断地址是否命中任意前缀；IPv4-mapped IPv6 会先归一化。
func (m *Matcher) Contains(addr netip.Addr) bool {
	if m == nil {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range m.prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// Blacklist 是支持原子替换的黑名单快照。
type Blacklist struct {
	path    string
	current atomic.Pointer[Matcher]
}

// LoadBlacklist 读取黑名单文件；缺失、不可读或没有有效条目时返回错误。
func LoadBlacklist(path string, logger *slog.Logger) (*Blacklist, error) {
	if logger == nil {
		logger = slog.Default()
	}
	matcher, count, err := loadBlacklistFile(path, logger)
	if err != nil {
		return nil, err
	}
	if count == 0 {
		return nil, fmt.Errorf("blacklist %q has no valid entries", path)
	}

	blacklist := &Blacklist{path: path}
	blacklist.current.Store(matcher)
	return blacklist, nil
}

// Contains 判断地址是否命中当前黑名单快照。
func (b *Blacklist) Contains(addr netip.Addr) bool {
	if b == nil {
		return false
	}
	return b.current.Load().Contains(addr)
}

// Reload 重新读取黑名单并原子替换旧快照。
// 读取或解析失败时保留旧快照；没有有效条目时返回 ErrNoEntries。
func (b *Blacklist) Reload(logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}
	matcher, count, err := loadBlacklistFile(b.path, logger)
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrNoEntries
	}
	b.current.Store(matcher)
	return nil
}

// Run 按 interval 周期重载黑名单；interval 为 0 时不启动。
func (b *Blacklist) Run(ctx context.Context, interval time.Duration, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	if b == nil || interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			b.reloadOnce(logger)
		}
	}
}

// reloadOnce 执行一次重载，并在失败时保留旧快照。
func (b *Blacklist) reloadOnce(logger *slog.Logger) {
	if err := b.Reload(logger); err != nil {
		if errors.Is(err, ErrNoEntries) {
			logger.Warn("blacklist reload produced no entries; keeping previous snapshot",
				"file", b.path,
			)
		} else {
			logger.Error("blacklist reload failed; keeping previous snapshot",
				"file", b.path,
				"reason", err,
			)
		}
	}
}

// loadBlacklistFile 读取文件并返回匹配器与有效条目数。
func loadBlacklistFile(path string, logger *slog.Logger) (*Matcher, int, error) {
	// #nosec G304 -- blacklist_file 路径由运维人员显式提供。
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("open blacklist %q: %w", path, err)
	}
	defer file.Close()

	prefixes := make([]netip.Prefix, 0)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		prefix, err := ParseEntry(line)
		if err != nil {
			logger.Warn("blacklist line skipped",
				"file", path,
				"line", lineNumber,
				"reason", err,
			)
			continue
		}
		prefixes = append(prefixes, prefix)
	}
	if err := scanner.Err(); err != nil {
		return nil, 0, fmt.Errorf("read blacklist %q: %w", path, err)
	}

	return NewMatcher(prefixes), len(prefixes), nil
}
