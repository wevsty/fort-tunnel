package logging

import (
	"bytes"
	"context"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestDebugOverridesConfigLevel 检查 --debug 优先级高于 log.level。
func TestDebugOverridesConfigLevel(t *testing.T) {
	logger, err := New("error", "text", true)
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	if !logger.Enabled(context.Background(), slog.LevelDebug) {
		t.Fatal("expected debug level to be enabled")
	}
}

// TestConfigLevelAppliesWithoutDebug 检查未开启 --debug 时使用配置级别。
func TestConfigLevelAppliesWithoutDebug(t *testing.T) {
	logger, err := New("error", "text", false)
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}
	if logger.Enabled(context.Background(), slog.LevelDebug) {
		t.Fatal("expected debug level to be disabled")
	}
	if !logger.Enabled(context.Background(), slog.LevelError) {
		t.Fatal("expected error level to be enabled")
	}
}

// TestInvalidLogOptionsRejected 检查非法级别和格式。
func TestInvalidLogOptionsRejected(t *testing.T) {
	if _, err := New("verbose", "text", false); err == nil {
		t.Fatal("expected invalid level error")
	}
	if _, err := New("info", "xml", false); err == nil {
		t.Fatal("expected invalid format error")
	}
}

// TestTextHandlerFormat 检查人类可读文本日志的固定格式。
func TestTextHandlerFormat(t *testing.T) {
	var output bytes.Buffer
	handler := newTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelInfo})

	record := slog.NewRecord(
		time.Date(2026, 11, 27, 22, 12, 18, 0, time.Local),
		slog.LevelWarn,
		"asp authentication failure",
		0,
	)
	record.AddAttrs(
		slog.String("event", "auth_failure"),
		slog.String("remote_ip", "1.2.3.4"),
		slog.String("protocol", "asp"),
		slog.String("reason", "bad_mac"),
	)
	if err := handler.Handle(context.Background(), record); err != nil {
		t.Fatalf("Handle returned error: %v", err)
	}

	want := "2026-11-27 22:12:18 [WARN] asp authentication failure: event=auth_failure remote_ip=1.2.3.4 protocol=asp reason=bad_mac\n"
	if output.String() != want {
		t.Fatalf("unexpected log line:\n got: %q\nwant: %q", output.String(), want)
	}
}

// TestTextHandlerQuotesValues 检查含空格的字段值会被引号包裹。
func TestTextHandlerQuotesValues(t *testing.T) {
	var output bytes.Buffer
	handler := newTextHandler(&output, nil)

	record := slog.NewRecord(time.Date(2026, 11, 27, 22, 12, 18, 0, time.Local), slog.LevelWarn, "backend dial failed", 0)
	record.AddAttrs(
		slog.String("remote", "127.0.0.1:2200"),
		slog.String("reason", "connection refused"),
	)
	if err := handler.Handle(context.Background(), record); err != nil {
		t.Fatalf("Handle returned error: %v", err)
	}

	want := `2026-11-27 22:12:18 [WARN] backend dial failed: remote=127.0.0.1:2200 reason="connection refused"` + "\n"
	if output.String() != want {
		t.Fatalf("unexpected log line:\n got: %q\nwant: %q", output.String(), want)
	}
}

// TestTextHandlerWithoutAttrs 检查没有字段时不输出多余冒号。
func TestTextHandlerWithoutAttrs(t *testing.T) {
	var output bytes.Buffer
	handler := newTextHandler(&output, nil)

	record := slog.NewRecord(time.Date(2026, 11, 27, 22, 12, 18, 0, time.Local), slog.LevelInfo, "tunnel stopped", 0)
	if err := handler.Handle(context.Background(), record); err != nil {
		t.Fatalf("Handle returned error: %v", err)
	}

	want := "2026-11-27 22:12:18 [INFO] tunnel stopped\n"
	if output.String() != want {
		t.Fatalf("unexpected log line:\n got: %q\nwant: %q", output.String(), want)
	}
}

// TestTextHandlerWithGroup 检查分组字段使用点分键名。
func TestTextHandlerWithGroup(t *testing.T) {
	var output bytes.Buffer
	handler := newTextHandler(&output, nil)
	grouped := handler.WithGroup("tunnel").WithAttrs([]slog.Attr{slog.String("mode", "server")})

	record := slog.NewRecord(time.Date(2026, 11, 27, 22, 12, 18, 0, time.Local), slog.LevelInfo, "tunnel started", 0)
	record.AddAttrs(slog.String("listen", "127.0.0.1:2200"))
	if err := grouped.Handle(context.Background(), record); err != nil {
		t.Fatalf("Handle returned error: %v", err)
	}

	want := "2026-11-27 22:12:18 [INFO] tunnel started: tunnel.mode=server tunnel.listen=127.0.0.1:2200\n"
	if output.String() != want {
		t.Fatalf("unexpected log line:\n got: %q\nwant: %q", output.String(), want)
	}
}

// TestTextHandlerFail2banPattern 检查 text 失败日志可被示例 fail2ban 规则匹配。
func TestTextHandlerFail2banPattern(t *testing.T) {
	var output bytes.Buffer
	handler := newTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelInfo})
	timestamp := time.Date(2026, 11, 28, 0, 0, 0, 0, time.Local)

	records := []slog.Record{
		slog.NewRecord(timestamp, slog.LevelWarn, "asp authentication failure", 0),
		slog.NewRecord(timestamp, slog.LevelWarn, "tls handshake failure", 0),
	}
	records[0].AddAttrs(
		slog.String("event", "auth_failure"),
		slog.String("remote_ip", "192.0.2.10"),
		slog.String("protocol", "asp"),
		slog.String("reason", "bad_mac"),
	)
	records[1].AddAttrs(
		slog.String("event", "tls_handshake_failure"),
		slog.String("remote_ip", "2001:db8::1"),
		slog.String("protocol", "tls"),
		slog.String("reason", "handshake_failed"),
	)
	for _, record := range records {
		if err := handler.Handle(context.Background(), record); err != nil {
			t.Fatalf("Handle returned error: %v", err)
		}
	}

	patterns := []*regexp.Regexp{
		regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \[WARN\] asp authentication failure: .*remote_ip=\S+.*$`),
		regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \[WARN\] tls handshake failure: .*remote_ip=\S+.*$`),
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != len(patterns) {
		t.Fatalf("log line count = %d, want %d", len(lines), len(patterns))
	}
	for i, pattern := range patterns {
		if !pattern.MatchString(lines[i]) {
			t.Fatalf("line %d does not match fail2ban pattern: %q", i, lines[i])
		}
	}
}

// TestParseLevel 检查级别别名。
func TestParseLevel(t *testing.T) {
	cases := map[string]slog.Level{
		"":        slog.LevelInfo,
		"info":    slog.LevelInfo,
		"debug":   slog.LevelDebug,
		"warn":    slog.LevelWarn,
		"warning": slog.LevelWarn,
		"error":   slog.LevelError,
	}
	for value, want := range cases {
		got, err := ParseLevel(value)
		if err != nil {
			t.Fatalf("ParseLevel(%q) returned error: %v", value, err)
		}
		if got != want {
			t.Fatalf("ParseLevel(%q) = %v, want %v", value, got, want)
		}
	}
}
