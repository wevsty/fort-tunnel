package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestParseUsers 检查注释、空行、首个冒号分割和 secret 空格保留。
func TestParseUsers(t *testing.T) {
	users, err := ParseUsers([]string{
		"alice:secret1",
		"# comment",
		"",
		"bob:sec:ret",
		"carol: secret with spaces ",
	})
	if err != nil {
		t.Fatalf("ParseUsers returned error: %v", err)
	}
	if len(users) != 3 {
		t.Fatalf("expected 3 users, got %d", len(users))
	}
	if users[0].Name != "alice" || users[0].Secret != "secret1" {
		t.Fatalf("unexpected first user: %#v", users[0])
	}
	if users[1].Name != "bob" || users[1].Secret != "sec:ret" {
		t.Fatalf("unexpected second user: %#v", users[1])
	}
	if users[2].Name != "carol" || users[2].Secret != " secret with spaces " {
		t.Fatalf("unexpected third user: %#v", users[2])
	}
}

// TestParseUsersRejectsInvalidLines 检查缺失分隔符、空用户名和空 secret。
func TestParseUsersRejectsInvalidLines(t *testing.T) {
	cases := []string{
		"missing-separator",
		":secret",
		"user:",
	}
	for _, value := range cases {
		if _, err := ParseUsers([]string{value}); err == nil {
			t.Fatalf("expected error for %q", value)
		}
	}
}

// TestMergeRejectsDuplicateNames 检查跨列表的用户名重复。
func TestMergeRejectsDuplicateNames(t *testing.T) {
	_, err := Merge(
		[]User{{Name: "alice", Secret: "one"}},
		[]User{{Name: "alice", Secret: "two"}},
	)
	if err == nil {
		t.Fatal("expected duplicate user error")
	}
}

// TestParseUsersFile 检查文件读取、CRLF 和注释行。
func TestParseUsersFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.htpasswd")
	content := "# comment\r\n\r\nalice:secret1\r\nbob:secret2\r\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	users, err := ParseUsersFile(path)
	if err != nil {
		t.Fatalf("ParseUsersFile returned error: %v", err)
	}
	if len(users) != 2 {
		t.Fatalf("expected 2 users, got %d", len(users))
	}
	if users[0].Name != "alice" || users[0].Secret != "secret1" {
		t.Fatalf("unexpected first user: %#v", users[0])
	}
	if users[1].Name != "bob" || users[1].Secret != "secret2" {
		t.Fatalf("unexpected second user: %#v", users[1])
	}
}

// TestParseUsersFileErrors 检查打开、解析与超长行错误。
func TestParseUsersFileErrors(t *testing.T) {
	if _, err := ParseUsersFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected open error")
	}

	badLine := filepath.Join(t.TempDir(), "bad.htpasswd")
	if err := os.WriteFile(badLine, []byte("missing-separator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseUsersFile(badLine); err == nil {
		t.Fatal("expected parse error")
	}

	longLine := filepath.Join(t.TempDir(), "long.htpasswd")
	if err := os.WriteFile(longLine, []byte(strings.Repeat("a", 1024*1024+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseUsersFile(longLine); err == nil {
		t.Fatal("expected scanner error")
	}
}

// TestMergeSuccess 检查没有重复用户名时的合并结果。
func TestMergeSuccess(t *testing.T) {
	users, err := Merge(
		[]User{{Name: "alice", Secret: "one"}},
		[]User{{Name: "bob", Secret: "two"}},
	)
	if err != nil {
		t.Fatalf("Merge returned error: %v", err)
	}
	if len(users) != 2 || users[0].Name != "alice" || users[1].Name != "bob" {
		t.Fatalf("unexpected merged users: %#v", users)
	}
}

// TestDropSecrets 检查原始 PSK 引用被清空且用户名保留。
func TestDropSecrets(t *testing.T) {
	users := []User{
		{Name: "alice", Secret: "one"},
		{Name: "bob", Secret: "two"},
	}
	DropSecrets(users)
	for i, user := range users {
		if user.Secret != "" {
			t.Fatalf("users[%d].Secret = %q, want empty", i, user.Secret)
		}
	}
	if users[0].Name != "alice" || users[1].Name != "bob" {
		t.Fatalf("names changed: %#v", users)
	}
}
