package version

import "testing"

// TestString 检查版本字符串按固定格式拼接。
func TestString(t *testing.T) {
	originalVersion, originalCommit, originalBuildTime := Version, Commit, BuildTime
	t.Cleanup(func() {
		Version, Commit, BuildTime = originalVersion, originalCommit, originalBuildTime
	})

	Version = "v1.2.3"
	Commit = "abc123"
	BuildTime = "2026-12-10T00:00:00Z"

	want := "v1.2.3 (commit abc123, built 2026-12-10T00:00:00Z)"
	if got := String(); got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}
