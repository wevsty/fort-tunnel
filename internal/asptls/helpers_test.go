package asptls

import (
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"

	"fort-tunnel/internal/asp"
	"fort-tunnel/internal/auth"
)

// testSpec 创建测试用哈希算法。
func testSpec(t *testing.T) asp.HashSpec {
	t.Helper()
	spec, err := asp.NewHashSpec("sha3-256")
	if err != nil {
		t.Fatalf("NewHashSpec returned error: %v", err)
	}
	return spec
}

// testIdentity 创建测试用 ASP 身份。
func testIdentity(t *testing.T, spec asp.HashSpec, name, secret string) asp.Identity {
	t.Helper()
	identity, err := asp.NewIdentity(spec, auth.User{Name: name, Secret: secret})
	if err != nil {
		t.Fatalf("NewIdentity returned error: %v", err)
	}
	return identity
}

// testRegistry 创建测试用用户注册表。
func testRegistry(t *testing.T, spec asp.HashSpec, users []auth.User) *asp.Registry {
	t.Helper()
	registry, err := asp.NewRegistry(spec, users)
	if err != nil {
		t.Fatalf("NewRegistry returned error: %v", err)
	}
	return registry
}

// discardLogger 返回丢弃全部输出的日志器。
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// decodeLastLogRecord 解析最后一行 JSON 日志。
func decodeLastLogRecord(t *testing.T, output string) map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) == 0 || lines[len(lines)-1] == "" {
		t.Fatal("no log output")
	}
	var record map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &record); err != nil {
		t.Fatalf("decode log record: %v", err)
	}
	return record
}
