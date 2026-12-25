package identity

import (
	"context"
	"errors"
	"testing"

	"fort-tunnel/internal/auth"
	"fort-tunnel/internal/hashspec"
)

// testSpec 创建测试用哈希算法。
func testSpec(t *testing.T) hashspec.Spec {
	t.Helper()
	spec, err := hashspec.New("blake2b-256")
	if err != nil {
		t.Fatalf("hashspec.New returned error: %v", err)
	}
	return spec
}

// TestRegistryLookup 检查正常用户派生与 USER_ID 查找。
func TestRegistryLookup(t *testing.T) {
	spec := testSpec(t)
	users := []auth.User{
		{Name: "alice", Secret: "alice-secret"},
		{Name: "bob", Secret: "bob-secret"},
	}
	registry, err := NewRegistry(spec, users)
	if err != nil {
		t.Fatalf("NewRegistry returned error: %v", err)
	}

	for _, user := range users {
		identity, err := New(spec, user)
		if err != nil {
			t.Fatalf("New returned error: %v", err)
		}
		got, ok := registry.Lookup(identity.UserID)
		if !ok {
			t.Fatalf("user %q not found", user.Name)
		}
		if got.Name != user.Name || string(got.Secret) != string(identity.Secret) {
			t.Fatalf("lookup mismatch for %q", user.Name)
		}
		gotByName, ok, err := registry.LookupByName(context.Background(), user.Name)
		if err != nil || !ok {
			t.Fatalf("LookupByName(%q) = ok %v, err %v", user.Name, ok, err)
		}
		if gotByName.Name != user.Name || string(gotByName.Secret) != string(identity.Secret) {
			t.Fatalf("name lookup mismatch for %q", user.Name)
		}
	}

	if _, ok := registry.Lookup(0); ok {
		t.Fatal("unexpected user for id 0")
	}
	if _, ok, err := registry.LookupByName(context.Background(), "nobody"); err != nil || ok {
		t.Fatalf("unexpected lookup result for unknown name: ok=%v err=%v", ok, err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok, err := registry.LookupByName(canceled, "alice"); !errors.Is(err, context.Canceled) || ok {
		t.Fatalf("canceled lookup = ok %v, err %v", ok, err)
	}
}

// TestNewRejectsInvalidInput 检查非法哈希规格与空字段。
func TestNewRejectsInvalidInput(t *testing.T) {
	spec := testSpec(t)
	if _, err := New(hashspec.Spec{}, auth.User{Name: "alice", Secret: "secret"}); err == nil {
		t.Fatal("expected invalid hash spec error")
	}
	if _, err := New(spec, auth.User{Name: "", Secret: "secret"}); err == nil {
		t.Fatal("expected empty user name error")
	}
	if _, err := New(spec, auth.User{Name: "alice", Secret: ""}); err == nil {
		t.Fatal("expected empty secret error")
	}
}

// TestNewRegistryRejectsInvalidUsers 检查注册表拒绝构造失败、重名与 USER_ID 冲突。
func TestNewRegistryRejectsInvalidUsers(t *testing.T) {
	spec := testSpec(t)
	if _, err := NewRegistry(spec, []auth.User{{Name: "", Secret: "secret"}}); err == nil {
		t.Fatal("expected identity error")
	}
	if _, err := newRegistry([]Identity{
		{Name: "alice", UserID: 1},
		{Name: "alice", UserID: 2},
	}); err == nil {
		t.Fatal("expected duplicate user name error")
	}
	if _, err := newRegistry([]Identity{
		{Name: "alice", UserID: 42},
		{Name: "bob", UserID: 42},
	}); err == nil {
		t.Fatal("expected user id collision error")
	}
}

// TestMainSecretPerUser 检查相同 PSK 下不同用户得到不同 MAIN_SECRET 与 USER_ID。
func TestMainSecretPerUser(t *testing.T) {
	spec := testSpec(t)
	alice, err := New(spec, auth.User{Name: "alice", Secret: "shared-secret"})
	if err != nil {
		t.Fatalf("New(alice) returned error: %v", err)
	}
	bob, err := New(spec, auth.User{Name: "bob", Secret: "shared-secret"})
	if err != nil {
		t.Fatalf("New(bob) returned error: %v", err)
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
	if _, ok, err := registry.LookupByName(context.Background(), "alice"); err != nil || ok {
		t.Fatalf("nil registry lookup = ok %v, err %v", ok, err)
	}
}

// TestNewDummySecret 检查 dummy 密钥长度与随机性基本属性。
func TestNewDummySecret(t *testing.T) {
	spec := testSpec(t)
	first := NewDummySecret(spec)
	second := NewDummySecret(spec)
	if len(first) != spec.Size || len(second) != spec.Size {
		t.Fatalf("dummy secret lengths = %d, %d, want %d", len(first), len(second), spec.Size)
	}
	if string(first) == string(second) {
		t.Fatal("dummy secrets should not be identical")
	}
}
