package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
)

// textTimeFormat 是人类可读文本日志使用的时间格式。
const textTimeFormat = "2006-01-02 15:04:05"

// messageEscaper 防止日志消息中的换行破坏单行日志结构。
var messageEscaper = strings.NewReplacer("\r", `\r`, "\n", `\n`)

// textHandler 输出人类可读的单行文本日志：
//
//	2026-11-27 22:12:18 [WARN] asp authentication failure: event=auth_failure remote_ip=1.2.3.4
type textHandler struct {
	writer io.Writer
	level  slog.Leveler
	mu     *sync.Mutex
	prefix string
	groups []string
}

// newTextHandler 创建人类可读文本处理器。
// options.Level 为 nil 时使用 info 级别；options 中的其他字段暂不支持。
func newTextHandler(writer io.Writer, options *slog.HandlerOptions) slog.Handler {
	level := slog.Leveler(slog.LevelInfo)
	if options != nil && options.Level != nil {
		level = options.Level
	}
	return &textHandler{
		writer: writer,
		level:  level,
		mu:     &sync.Mutex{},
	}
}

// Enabled 判断给定级别是否需要输出。
func (h *textHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level.Level()
}

// Handle 把单条记录格式化为人类可读文本并写入输出。
func (h *textHandler) Handle(_ context.Context, record slog.Record) error {
	timestamp := record.Time
	if timestamp.IsZero() {
		timestamp = time.Now()
	}

	var line strings.Builder
	line.WriteString(timestamp.Format(textTimeFormat))
	line.WriteString(" [")
	line.WriteString(record.Level.String())
	line.WriteString("] ")
	line.WriteString(messageEscaper.Replace(record.Message))

	var fields strings.Builder
	fields.WriteString(h.prefix)
	prefix := groupPrefix(h.groups)
	record.Attrs(func(attr slog.Attr) bool {
		appendTextAttr(&fields, prefix, attr)
		return true
	})

	if fields.Len() > 0 {
		line.WriteString(": ")
		line.WriteString(strings.TrimSuffix(fields.String(), " "))
	}
	line.WriteByte('\n')

	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.writer, line.String())
	return err
}

// WithAttrs 返回携带预渲染字段的新处理器。
func (h *textHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}

	var fields strings.Builder
	fields.WriteString(h.prefix)
	prefix := groupPrefix(h.groups)
	for _, attr := range attrs {
		appendTextAttr(&fields, prefix, attr)
	}

	clone := *h
	clone.prefix = fields.String()
	return &clone
}

// WithGroup 返回带分组前缀的新处理器。
func (h *textHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	clone := *h
	clone.groups = append(append([]string(nil), h.groups...), name)
	return &clone
}

// appendTextAttr 按 key=value 形式追加一个属性，分组属性展开为点分键名。
func appendTextAttr(builder *strings.Builder, prefix string, attr slog.Attr) {
	attr.Value = attr.Value.Resolve()
	if attr.Equal(slog.Attr{}) {
		return
	}

	if attr.Value.Kind() == slog.KindGroup {
		groupPrefix := prefix
		if attr.Key != "" {
			groupPrefix += attr.Key + "."
		}
		for _, child := range attr.Value.Group() {
			appendTextAttr(builder, groupPrefix, child)
		}
		return
	}

	if attr.Key == "" {
		return
	}
	builder.WriteString(prefix)
	builder.WriteString(attr.Key)
	builder.WriteByte('=')
	builder.WriteString(formatTextValue(attr.Value))
	builder.WriteByte(' ')
}

// formatTextValue 把属性值转换为文本；需要时使用双引号包裹。
func formatTextValue(value slog.Value) string {
	switch value.Kind() {
	case slog.KindString:
		return quoteTextValue(value.String())
	case slog.KindInt64:
		return strconv.FormatInt(value.Int64(), 10)
	case slog.KindUint64:
		return strconv.FormatUint(value.Uint64(), 10)
	case slog.KindFloat64:
		return strconv.FormatFloat(value.Float64(), 'g', -1, 64)
	case slog.KindBool:
		return strconv.FormatBool(value.Bool())
	case slog.KindDuration:
		return value.Duration().String()
	case slog.KindTime:
		return quoteTextValue(value.Time().Format(time.RFC3339))
	case slog.KindAny:
		return quoteTextValue(fmt.Sprint(value.Any()))
	default:
		return quoteTextValue(value.String())
	}
}

// quoteTextValue 在值包含空白、引号、等号或控制字符时使用双引号包裹。
func quoteTextValue(value string) string {
	if !needsQuoting(value) {
		return value
	}
	return strconv.Quote(value)
}

// needsQuoting 判断属性值是否必须加引号才能保持单行可解析。
func needsQuoting(value string) bool {
	if value == "" {
		return true
	}
	for _, r := range value {
		if r <= ' ' || r == '"' || r == '=' || r == 0x7f {
			return true
		}
	}
	return false
}

// groupPrefix 把分组名转换为点分前缀。
func groupPrefix(groups []string) string {
	if len(groups) == 0 {
		return ""
	}
	return strings.Join(groups, ".") + "."
}
