package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// resetRandFlags 重置 rand 子命令的选项状态，避免多次 Execute 相互影响。
func resetRandFlags(t *testing.T) {
	t.Helper()

	defaults := map[string]string{
		"base64": "true",
		"hex":    "false",
	}
	for name, value := range defaults {
		flag := randCmd.Flags().Lookup(name)
		if flag == nil {
			t.Fatalf("rand flag %q not found", name)
		}
		if err := flag.Value.Set(value); err != nil {
			t.Fatalf("reset rand flag %q: %v", name, err)
		}
		flag.Changed = false
	}
}

// executeRoot 执行根命令并返回标准输出、标准错误和错误。
func executeRoot(t *testing.T, args ...string) (string, string, error) {
	t.Helper()

	var stdout, stderr bytes.Buffer
	rootCmd.SetArgs(args)
	rootCmd.SetOut(&stdout)
	rootCmd.SetErr(&stderr)
	err := rootCmd.Execute()
	return stdout.String(), stderr.String(), err
}

// TestRandBase64Default 检查默认输出 base64 且长度正确。
func TestRandBase64Default(t *testing.T) {
	resetRootInfoFlags()
	resetRandFlags(t)

	stdout, stderr, err := executeRoot(t, "rand", "32")
	if err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	if stderr != "" {
		t.Fatalf("unexpected stderr: %q", stderr)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(stdout))
	if err != nil {
		t.Fatalf("decode base64 output: %v", err)
	}
	if len(decoded) != 32 {
		t.Fatalf("decoded length = %d, want 32", len(decoded))
	}
}

// TestRandImplicitDefaultLength 检查不传长度时默认生成 32 字节。
func TestRandImplicitDefaultLength(t *testing.T) {
	resetRootInfoFlags()
	resetRandFlags(t)

	stdout, stderr, err := executeRoot(t, "rand")
	if err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	if stderr != "" {
		t.Fatalf("unexpected stderr: %q", stderr)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(stdout))
	if err != nil {
		t.Fatalf("decode base64 output: %v", err)
	}
	if len(decoded) != 32 {
		t.Fatalf("decoded length = %d, want 32", len(decoded))
	}
}

// TestRandBase64Flag 检查显式 --base64 与默认行为一致。
func TestRandBase64Flag(t *testing.T) {
	resetRootInfoFlags()
	resetRandFlags(t)

	stdout, _, err := executeRoot(t, "rand", "--base64", "16")
	if err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	if _, err := base64.StdEncoding.DecodeString(strings.TrimSpace(stdout)); err != nil {
		t.Fatalf("decode base64 output: %v", err)
	}
}

// TestRandHex 检查 --hex 输出十六进制。
func TestRandHex(t *testing.T) {
	resetRootInfoFlags()
	resetRandFlags(t)

	stdout, stderr, err := executeRoot(t, "rand", "--hex", "32")
	if err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	if stderr != "" {
		t.Fatalf("unexpected stderr: %q", stderr)
	}
	decoded, err := hex.DecodeString(strings.TrimSpace(stdout))
	if err != nil {
		t.Fatalf("decode hex output: %v", err)
	}
	if len(decoded) != 32 {
		t.Fatalf("decoded length = %d, want 32", len(decoded))
	}
}

// TestRandShortLengthWarns 检查长度不足时输出警告但不失败。
func TestRandShortLengthWarns(t *testing.T) {
	resetRootInfoFlags()
	resetRandFlags(t)

	stdout, stderr, err := executeRoot(t, "rand", "16")
	if err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	if !strings.Contains(stderr, "shorter than the recommended") {
		t.Fatalf("missing warning: %q", stderr)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(stdout))
	if err != nil {
		t.Fatalf("decode base64 output: %v", err)
	}
	if len(decoded) != 16 {
		t.Fatalf("decoded length = %d, want 16", len(decoded))
	}
}

// TestRandInvalidLength 检查非法长度被拒绝。
func TestRandInvalidLength(t *testing.T) {
	resetRootInfoFlags()

	for _, size := range []string{"0", "abc", "1048577"} {
		resetRandFlags(t)
		if _, _, err := executeRoot(t, "rand", size); err == nil {
			t.Fatalf("expected error for length %q", size)
		}
	}
}

// TestRandConflictingEncodings 检查同时指定 base64 与 hex 被拒绝。
func TestRandConflictingEncodings(t *testing.T) {
	resetRootInfoFlags()
	resetRandFlags(t)

	if _, _, err := executeRoot(t, "rand", "--base64", "--hex", "32"); err == nil {
		t.Fatal("expected conflicting encoding error")
	}
}

// TestRandomSecret 检查编码后长度与随机性。
func TestRandomSecret(t *testing.T) {
	for _, useHex := range []bool{false, true} {
		first, err := randomSecret(32, useHex)
		if err != nil {
			t.Fatalf("randomSecret returned error: %v", err)
		}
		second, err := randomSecret(32, useHex)
		if err != nil {
			t.Fatalf("randomSecret returned error: %v", err)
		}
		if first == second {
			t.Fatal("two random secrets should not be identical")
		}

		var decoded []byte
		if useHex {
			decoded, err = hex.DecodeString(first)
		} else {
			decoded, err = base64.StdEncoding.DecodeString(first)
		}
		if err != nil {
			t.Fatalf("decode output: %v", err)
		}
		if len(decoded) != 32 {
			t.Fatalf("decoded length = %d, want 32", len(decoded))
		}
	}
}
