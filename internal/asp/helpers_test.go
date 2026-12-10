package asp

// testSalt 生成可区分的测试 salt。
func testSalt(seed byte) [SaltSize]byte {
	var salt [SaltSize]byte
	for i := range salt {
		salt[i] = seed
	}
	return salt
}
