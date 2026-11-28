package auth

import (
	"os"
	"path/filepath"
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
