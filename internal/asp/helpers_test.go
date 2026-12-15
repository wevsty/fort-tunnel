package asp

import (
	"fort-tunnel/internal/auth"
	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/identity"
)

// HashSpec 是测试中对通用哈希规格的别名。
type HashSpec = hashspec.Spec

// Identity 是测试中对通用用户身份的别名。
type Identity = identity.Identity

// Registry 是测试中对通用用户注册表的别名。
type Registry = identity.Registry

// NewHashSpec 委托通用哈希规格构造。
func NewHashSpec(name string) (HashSpec, error) {
	return hashspec.New(name)
}

// NewIdentity 委托通用用户身份派生。
func NewIdentity(spec HashSpec, user auth.User) (Identity, error) {
	return identity.New(spec, user)
}

// NewRegistry 委托通用用户注册表派生。
func NewRegistry(spec HashSpec, users []auth.User) (*Registry, error) {
	return identity.NewRegistry(spec, users)
}

// testSalt 生成可区分的测试 salt。
func testSalt(seed byte) [SaltSize]byte {
	var salt [SaltSize]byte
	for i := range salt {
		salt[i] = seed
	}
	return salt
}
