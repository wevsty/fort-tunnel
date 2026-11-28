// Package version 保存构建时注入的版本信息。
package version

import "fmt"

var (
	// Version 是构建版本，默认 dev，可在构建时覆盖。
	Version = "dev"
	// Commit 是构建时的提交号，未知时为 unknown。
	Commit = "unknown"
	// BuildTime 是构建时间，未知时为 unknown。
	BuildTime = "unknown"
)

// String 返回人类可读的完整版本信息。
func String() string {
	return fmt.Sprintf("%s (commit %s, built %s)", Version, Commit, BuildTime)
}
