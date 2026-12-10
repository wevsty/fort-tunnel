package asp

import (
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"fmt"
	"hash"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// HashSpec 描述 ASP/ASPTLS 启动时固定的哈希算法。
type HashSpec struct {
	Name string
	Size int
	New  func() hash.Hash
}

// NewHashSpec 根据配置值构造哈希算法；空值和 auto 等价于 blake2b-256。
// 所有支持的算法输出长度均不低于 AUTH_HASH 长度。
func NewHashSpec(name string) (HashSpec, error) {
	normalized := strings.ToLower(strings.TrimSpace(name))

	var spec HashSpec
	switch normalized {
	case "", "auto", "blake2b-256":
		spec = HashSpec{Name: "blake2b-256", New: newBlake2b256}
	case "blake2b-384":
		spec = HashSpec{Name: "blake2b-384", New: newBlake2b384}
	case "blake2b-512":
		spec = HashSpec{Name: "blake2b-512", New: newBlake2b512}
	case "sha256":
		spec = HashSpec{Name: "sha256", New: sha256.New}
	case "sha384":
		spec = HashSpec{Name: "sha384", New: sha512.New384}
	case "sha512":
		spec = HashSpec{Name: "sha512", New: sha512.New}
	case "sha3-256":
		spec = HashSpec{Name: "sha3-256", New: newSHA3_256}
	case "sha3-384":
		spec = HashSpec{Name: "sha3-384", New: newSHA3_384}
	case "sha3-512":
		spec = HashSpec{Name: "sha3-512", New: newSHA3_512}
	default:
		return HashSpec{}, fmt.Errorf("unsupported hash algorithm %q", name)
	}

	spec.Size = spec.New().Size()
	return spec, nil
}

// newBlake2b256 创建 BLAKE2b-256 摘要。
func newBlake2b256() hash.Hash {
	// nil key 长度合法，blake2b.New256 不会返回错误。
	digest, _ := blake2b.New256(nil)
	return digest
}

// newBlake2b384 创建 BLAKE2b-384 摘要。
func newBlake2b384() hash.Hash {
	// nil key 长度合法，blake2b.New384 不会返回错误。
	digest, _ := blake2b.New384(nil)
	return digest
}

// newBlake2b512 创建 BLAKE2b-512 摘要。
func newBlake2b512() hash.Hash {
	// nil key 长度合法，blake2b.New512 不会返回错误。
	digest, _ := blake2b.New512(nil)
	return digest
}

// newSHA3_256 创建 SHA3-256 摘要。
func newSHA3_256() hash.Hash {
	return sha3.New256()
}

// newSHA3_384 创建 SHA3-384 摘要。
func newSHA3_384() hash.Hash {
	return sha3.New384()
}

// newSHA3_512 创建 SHA3-512 摘要。
func newSHA3_512() hash.Hash {
	return sha3.New512()
}
