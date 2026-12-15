package hashspec

import (
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"fmt"
	"hash"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// MinSize 是协议允许的最小哈希输出长度。
const MinSize = 32

// Spec 描述启动时固定的哈希算法。
type Spec struct {
	Name string
	Size int
	New  func() hash.Hash
}

// Valid 报告哈希算法规格是否可用。
func (s Spec) Valid() bool {
	return s.New != nil && s.Size >= MinSize
}

// New 根据配置值构造哈希算法；空值和 auto 等价于 blake2b-256。
func New(name string) (Spec, error) {
	normalized := strings.ToLower(strings.TrimSpace(name))

	var spec Spec
	switch normalized {
	case "", "auto", "blake2b-256":
		spec = Spec{Name: "blake2b-256", New: newBlake2b256}
	case "blake2b-384":
		spec = Spec{Name: "blake2b-384", New: newBlake2b384}
	case "blake2b-512":
		spec = Spec{Name: "blake2b-512", New: newBlake2b512}
	case "sha256":
		spec = Spec{Name: "sha256", New: sha256.New}
	case "sha384":
		spec = Spec{Name: "sha384", New: sha512.New384}
	case "sha512":
		spec = Spec{Name: "sha512", New: sha512.New}
	case "sha3-256":
		spec = Spec{Name: "sha3-256", New: newSHA3_256}
	case "sha3-384":
		spec = Spec{Name: "sha3-384", New: newSHA3_384}
	case "sha3-512":
		spec = Spec{Name: "sha3-512", New: newSHA3_512}
	default:
		return Spec{}, fmt.Errorf("unsupported hash algorithm %q", name)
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
