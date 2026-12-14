package auth

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// User 表示一个尚未派生密钥的用户身份。
// Secret 是高熵预共享密钥，任何日志和错误信息都不得输出该字段。
type User struct {
	Name   string
	Secret string
}

// ParseUsers 解析 YAML 中的 users 列表。
// 空行和以 # 开头的行会被跳过，其余行按第一个冒号分割。
func ParseUsers(values []string) ([]User, error) {
	users := make([]User, 0, len(values))
	for i, value := range values {
		user, ok, err := parseLine(value)
		if err != nil {
			return nil, fmt.Errorf("users[%d]: %w", i, err)
		}
		if ok {
			users = append(users, user)
		}
	}
	return users, nil
}

// ParseUsersFile 从 htpasswd 风格的文件读取用户列表。
// 文件格式为一行一个 USER_NAME:USER_INPUT_SECRET，冒号后的内容按字面量处理。
func ParseUsersFile(path string) ([]User, error) {
	// #nosec G304 -- users_file 路径由运维人员显式提供。
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open users file %q: %w", path, err)
	}
	defer file.Close()

	users := make([]User, 0)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		user, ok, err := parseLine(scanner.Text())
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, lineNumber, err)
		}
		if ok {
			users = append(users, user)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read users file %q: %w", path, err)
	}
	return users, nil
}

// Merge 合并多个用户列表并检查用户名重复。
func Merge(groups ...[]User) ([]User, error) {
	total := 0
	for _, group := range groups {
		total += len(group)
	}
	users := make([]User, 0, total)
	seen := make(map[string]struct{}, total)
	for _, group := range groups {
		for _, user := range group {
			if _, ok := seen[user.Name]; ok {
				return nil, fmt.Errorf("duplicate user %q", user.Name)
			}
			seen[user.Name] = struct{}{}
			users = append(users, user)
		}
	}
	return users, nil
}

func parseLine(line string) (User, bool, error) {
	line = strings.TrimSuffix(line, "\r")
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return User{}, false, nil
	}

	name, secret, ok := strings.Cut(line, ":")
	if !ok {
		return User{}, false, fmt.Errorf("missing ':' separator")
	}
	// name 必须复制成独立字符串，避免与整行（含 secret）共享底层数组。
	name = strings.Clone(strings.TrimSpace(name))
	if name == "" {
		return User{}, false, fmt.Errorf("empty user name")
	}
	if secret == "" {
		return User{}, false, fmt.Errorf("empty user secret")
	}
	return User{Name: name, Secret: secret}, true, nil
}

// DropSecrets 丢弃 USER_INPUT_SECRET 的引用，交由 GC 回收。
// GC 不会清零底层内存，这里只缩短 secret 的可达生命周期。
func DropSecrets(users []User) {
	for i := range users {
		users[i].Secret = ""
	}
}
