package hashspec

import (
	"testing"
)

// TestNewSupportedAlgorithms 检查全部受支持算法与默认值。
func TestNewSupportedAlgorithms(t *testing.T) {
	cases := map[string]int{
		"":             32,
		"auto":         32,
		"blake2b-256":  32,
		"blake2b-384":  48,
		"blake2b-512":  64,
		"sha256":       32,
		"sha384":       48,
		"sha512":       64,
		"sha3-256":     32,
		"sha3-384":     48,
		"sha3-512":     64,
		"  SHA3-512  ": 64,
	}
	for name, size := range cases {
		spec, err := New(name)
		if err != nil {
			t.Fatalf("New(%q) returned error: %v", name, err)
		}
		if !spec.Valid() {
			t.Fatalf("New(%q) returned invalid spec", name)
		}
		if spec.Size != size {
			t.Fatalf("New(%q).Size = %d, want %d", name, spec.Size, size)
		}
		if spec.New().Size() != size {
			t.Fatalf("New(%q).New().Size() = %d, want %d", name, spec.New().Size(), size)
		}
		if spec.Name == "" {
			t.Fatalf("New(%q) returned empty name", name)
		}
	}
}

// TestNewRejectsUnsupportedAlgorithm 检查未知算法被拒绝。
func TestNewRejectsUnsupportedAlgorithm(t *testing.T) {
	for _, name := range []string{"md5", "sha1", "sha3-224"} {
		if _, err := New(name); err == nil {
			t.Fatalf("expected error for %q", name)
		}
	}
}

// TestSpecValid 检查合法与非法规格判断。
func TestSpecValid(t *testing.T) {
	if (Spec{}).Valid() {
		t.Fatal("zero spec must be invalid")
	}
	if (Spec{Size: MinSize - 1, New: newSHA3_256}).Valid() {
		t.Fatal("short output spec must be invalid")
	}
	if !(Spec{Size: MinSize, New: newSHA3_256}).Valid() {
		t.Fatal("minimum output spec should be valid")
	}
}
