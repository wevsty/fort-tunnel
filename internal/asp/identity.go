package asp

import (
	"crypto/hmac"
	"encoding/binary"
	"fmt"

	"fort-tunnel/internal/auth"
)

// Identity 是用户派生身份。
// Secret 保存 MAIN_SECRET，任何日志和错误信息都不得输出该字段。
type Identity struct {
	Name   string
	UserID uint64
	Secret []byte
}

// NewIdentity 从用户输入密钥派生 MAIN_SECRET 与 USER_ID。
func NewIdentity(spec HashSpec, user auth.User) (Identity, error) {
	if spec.New == nil || spec.Size < AuthHashSize {
		return Identity{}, fmt.Errorf("invalid hash spec")
	}
	if user.Name == "" {
		return Identity{}, fmt.Errorf("user name is empty")
	}
	if user.Secret == "" {
		return Identity{}, fmt.Errorf("user %q has empty secret", user.Name)
	}

	secret := deriveMainSecret(spec, user.Secret, user.Name)
	return Identity{
		Name:   user.Name,
		UserID: deriveUserID(spec, secret, user.Name),
		Secret: secret,
	}, nil
}

// deriveMainSecret 计算每个用户独立的根密钥。
func deriveMainSecret(spec HashSpec, userSecret, userName string) []byte {
	mac := hmac.New(spec.New, []byte(userSecret))
	mac.Write([]byte(labelMainSecret))
	mac.Write([]byte(labelSeparator))
	mac.Write([]byte(userName))
	return mac.Sum(nil)
}

// deriveUserID 按 ALLOWED_USER_NAME-USER_NAME 派生并取前 UserIDSize 字节。
func deriveUserID(spec HashSpec, mainSecret []byte, userName string) uint64 {
	mac := hmac.New(spec.New, mainSecret)
	mac.Write([]byte(labelUserIDPrefix))
	mac.Write([]byte(labelSeparator))
	mac.Write([]byte(userName))
	sum := mac.Sum(nil)
	return binary.BigEndian.Uint64(sum[:UserIDSize])
}

// Registry 是服务端 USER_ID -> Identity 映射。
type Registry struct {
	byID map[uint64]Identity
}

// NewRegistry 派生全部用户身份，并拒绝重名和 USER_ID 冲突。
func NewRegistry(spec HashSpec, users []auth.User) (*Registry, error) {
	identities := make([]Identity, 0, len(users))
	for _, user := range users {
		identity, err := NewIdentity(spec, user)
		if err != nil {
			return nil, fmt.Errorf("build identity: %w", err)
		}
		identities = append(identities, identity)
	}
	return newRegistry(identities)
}

// newRegistry 从已派生身份构造注册表，便于测试注入冲突数据。
func newRegistry(identities []Identity) (*Registry, error) {
	byID := make(map[uint64]Identity, len(identities))
	names := make(map[string]struct{}, len(identities))
	for _, identity := range identities {
		if _, exists := names[identity.Name]; exists {
			return nil, fmt.Errorf("duplicate user name %q", identity.Name)
		}
		if existing, exists := byID[identity.UserID]; exists {
			return nil, fmt.Errorf(
				"user id collision between %q and %q",
				existing.Name, identity.Name,
			)
		}
		names[identity.Name] = struct{}{}
		byID[identity.UserID] = identity
	}
	return &Registry{byID: byID}, nil
}

// Lookup 按 USER_ID 查找用户身份。
func (r *Registry) Lookup(userID uint64) (Identity, bool) {
	if r == nil {
		return Identity{}, false
	}
	identity, ok := r.byID[userID]
	return identity, ok
}
