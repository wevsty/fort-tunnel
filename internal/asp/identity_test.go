package asp

import (
	"testing"

	"fort-tunnel/internal/auth"
)

// TestRegistryLookup 检查正常用户派生与 USER_ID 查找。
func TestRegistryLookup(t *testing.T) {
	spec, err := NewHashSpec("blake2b-256")
	if err != nil {
		t.Fatalf("NewHashSpec returned error: %v", err)
	}

	users := []auth.User{
		{Name: "alice", Secret: "alice-secret"},
		{Name: "bob", Secret: "bob-secret"},
	}
	registry, err := NewRegistry(spec, users)
	if err != nil {
		t.Fatalf("NewRegistry returned error: %v", err)
	}

	for _, user := range users {
		identity, err := NewIdentity(spec, user)
		if err != nil {
			t.Fatalf("NewIdentity returned error: %v", err)
		}
		got, ok := registry.Lookup(identity.UserID)
		if !ok {
			t.Fatalf("user %q not found", user.Name)
		}
		if got.Name != user.Name || string(got.Secret) != string(identity.Secret) {
			t.Fatalf("lookup mismatch for %q", user.Name)
		}
	}

	if _, ok := registry.Lookup(0); ok {
		t.Fatal("unexpected user for id 0")
	}
}

// TestNewIdentityRejectsEmptyFields 检查空用户名和空 secret 被拒绝。
func TestNewIdentityRejectsEmptyFields(t *testing.T) {
	spec, err := NewHashSpec("sha256")
	if err != nil {
		t.Fatalf("NewHashSpec returned error: %v", err)
	}

	if _, err := NewIdentity(spec, auth.User{Name: "", Secret: "secret"}); err == nil {
		t.Fatal("expected empty user name error")
	}
	if _, err := NewIdentity(spec, auth.User{Name: "alice", Secret: ""}); err == nil {
		t.Fatal("expected empty secret error")
	}
}

// TestNewRegistryRejectsDuplicateNames 检查注册表拒绝重名。
func TestNewRegistryRejectsDuplicateNames(t *testing.T) {
	_, err := newRegistry([]Identity{
		{Name: "alice", UserID: 1},
		{Name: "alice", UserID: 2},
	})
	if err == nil {
		t.Fatal("expected duplicate user name error")
	}
}

// TestNewRegistryRejectsUserIDCollision 检查注册表拒绝 USER_ID 冲突。
func TestNewRegistryRejectsUserIDCollision(t *testing.T) {
	_, err := newRegistry([]Identity{
		{Name: "alice", UserID: 42},
		{Name: "bob", UserID: 42},
	})
	if err == nil {
		t.Fatal("expected user id collision error")
	}
}

// TestMainSecretPerUser 检查相同 PSK 下不同用户得到不同 MAIN_SECRET 与 USER_ID。
func TestMainSecretPerUser(t *testing.T) {
	spec, err := NewHashSpec("blake2b-256")
	if err != nil {
		t.Fatalf("NewHashSpec returned error: %v", err)
	}

	alice, err := NewIdentity(spec, auth.User{Name: "alice", Secret: "shared-secret"})
	if err != nil {
		t.Fatalf("NewIdentity(alice) returned error: %v", err)
	}
	bob, err := NewIdentity(spec, auth.User{Name: "bob", Secret: "shared-secret"})
	if err != nil {
		t.Fatalf("NewIdentity(bob) returned error: %v", err)
	}

	if string(alice.Secret) == string(bob.Secret) {
		t.Fatal("different users with the same PSK must not share MAIN_SECRET")
	}
	if alice.UserID == bob.UserID {
		t.Fatal("different users with the same PSK must not share USER_ID")
	}
}

// TestNilRegistryLookup 检查 nil 注册表按未找到处理。
func TestNilRegistryLookup(t *testing.T) {
	var registry *Registry
	if _, ok := registry.Lookup(1); ok {
		t.Fatal("nil registry should not find users")
	}
}
