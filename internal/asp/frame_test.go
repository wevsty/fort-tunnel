package asp

import (
	"encoding/hex"
	"strconv"
	"testing"
	"time"

	"fort-tunnel/internal/auth"
)

// TestFixedVectors 用固定测试向量校验 MAIN_SECRET、USER_ID 和 DATA_FRAME。
// 向量由独立实现生成，覆盖全部支持的哈希算法。
func TestFixedVectors(t *testing.T) {
	const userName = "alice"
	const userPSK = "fixed-test-secret"
	const timestamp = uint64(1700000000)

	var salt [SaltSize]byte
	for i := range salt {
		salt[i] = byte(i)
	}

	cases := []struct {
		algorithm string
		rootHex   string
		userID    string
		frame     string
	}{
		{
			algorithm: "blake2b-256",
			rootHex:   "bfbbc97ede819c70ea109e955ef17cff8ddfd3b9657c023c013499f2255b964b",
			userID:    "0x684de7e93bd1d993",
			frame:     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000000006553f100684de7e93bd1d9932fcbe13adfc975e3710eb21153a7780f03d112fbefe39b4d23c609ab9aa99a93",
		},
		{
			algorithm: "blake2b-384",
			rootHex:   "31976d63dde5ccf91b7c8c003c233cf860c35fd992fe4f5d02656974dcd5ae2843007841fb107dc93b8d791335a56f70",
			userID:    "0x86a4c45507366056",
			frame:     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000000006553f10086a4c455073660564f7c1409270c6db6f68b6dffff2f286b413659466ebac1bb33859f4445c8374c",
		},
		{
			algorithm: "blake2b-512",
			rootHex:   "b0a4284dafcbe878d35a7079f89644abce01fe2a9ba195e7a9a0b59939b6240338544d4b3feec27e90bdde449078b0e9dc1fb14d849a8c058efbb47e98a284b7",
			userID:    "0x0d82d12acdc06167",
			frame:     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000000006553f1000d82d12acdc0616770cec987b78da46b8b26194d6a0a0fb66ad548ce17dea95b5ce03e30cf390659",
		},
		{
			algorithm: "sha256",
			rootHex:   "46ade682b6c7eba5e3f90cb8f91de7729cdbc4f65be72323fdbe24c9734b4119",
			userID:    "0x1fe900e2700417a7",
			frame:     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000000006553f1001fe900e2700417a7f6e9c46c0139577afa7798a1db118f076bb97c59f8bacce83900efd02aef4a9d",
		},
		{
			algorithm: "sha384",
			rootHex:   "f68fe4bebde65f67c7afe0592f5cbc2861ed6da10c7f9455a5caf179c8f90aae354f83280891ff29782497ab1ecece20",
			userID:    "0x90783261a1737089",
			frame:     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000000006553f10090783261a1737089dd6b11349bc7e536f806de7320ea89a644a45bd5f0638fb20b0f42a322246f66",
		},
		{
			algorithm: "sha512",
			rootHex:   "5dc4e5b5d56577b686f18a029c78cc5d2bff3d40d8fa89a9d42ecc0a3678b136d31449386ff37b73f52cac8d073704b8d398c2cc9c00a8b2b8ea7f747a219907",
			userID:    "0x7fdef717a32e2a3f",
			frame:     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000000006553f1007fdef717a32e2a3f73d974065982ac9bbacb6cea99b3e404a3674c03cec66ba7ccd09c8e63ef57b9",
		},
		{
			algorithm: "sha3-256",
			rootHex:   "07e48546899df717b20dbbcf650d67ff5bb0d6a71a27c29c2798e27744dfb4b5",
			userID:    "0xd241b9a863edde0b",
			frame:     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000000006553f100d241b9a863edde0ba2cb5af7777e0453599586f323099447e2c85be86b2d172101473bfeee965d05",
		},
		{
			algorithm: "sha3-384",
			rootHex:   "ea6a7e0775f4f4afe40b5e09613a776c1621e6cd5c8e6ce74ca2a96c4f5985d027a6b1007aa61f42646b5ac7793f2139",
			userID:    "0x0c115599ccebf3dc",
			frame:     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000000006553f1000c115599ccebf3dc92440d5e8bb4bc8b1b9df00f72cc338605e15408efceb98b4c7eae13c13a5a1d",
		},
		{
			algorithm: "sha3-512",
			rootHex:   "1307736b36257fd44377d7f66f88f965c46f826ec4209d584e5f2f80a9b6eb7d20a1128505e549e5d20c40cb10f4a66a92957ff91cb689241ddd1dbda1a33e6b",
			userID:    "0x4bac9b70efb54ca2",
			frame:     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000000006553f1004bac9b70efb54ca292af3e2db589578aff6d99f5444f6386cbd669c710fb16d8faae11006a08d1b6",
		},
	}

	for _, tc := range cases {
		t.Run(tc.algorithm, func(t *testing.T) {
			spec, err := NewHashSpec(tc.algorithm)
			if err != nil {
				t.Fatalf("NewHashSpec returned error: %v", err)
			}

			identity, err := NewIdentity(spec, auth.User{Name: userName, Secret: userPSK})
			if err != nil {
				t.Fatalf("NewIdentity returned error: %v", err)
			}
			if got := hex.EncodeToString(identity.Secret); got != tc.rootHex {
				t.Fatalf("MAIN_SECRET = %s, want %s", got, tc.rootHex)
			}

			wantUserID, err := strconv.ParseUint(tc.userID, 0, 64)
			if err != nil {
				t.Fatalf("parse expected user id: %v", err)
			}
			if identity.UserID != wantUserID {
				t.Fatalf("USER_ID = 0x%016x, want %s", identity.UserID, tc.userID)
			}

			publicMessage := buildPublicMessage(salt, timestamp, identity.UserID)
			authHash := computeAuthHash(spec, identity.Secret, publicMessage)
			frame := assembleDataFrame(salt, timestamp, identity.UserID, authHash)

			if got := hex.EncodeToString(frame[:]); got != tc.frame {
				t.Fatalf("DATA_FRAME = %s, want %s", got, tc.frame)
			}
			if len(tc.frame) != DataFrameSize*2 {
				t.Fatalf("fixed vector length = %d hex chars, want %d", len(tc.frame), DataFrameSize*2)
			}
		})
	}
}

// TestDataFrameRoundTrip 检查帧序列化与解析保持一致。
func TestDataFrameRoundTrip(t *testing.T) {
	spec, err := NewHashSpec("sha3-256")
	if err != nil {
		t.Fatalf("NewHashSpec returned error: %v", err)
	}
	// #nosec G101 -- 测试用固定输入，不是真实凭据。
	identity, err := NewIdentity(spec, auth.User{Name: "alice", Secret: "round-trip-secret"})
	if err != nil {
		t.Fatalf("NewIdentity returned error: %v", err)
	}

	var salt [SaltSize]byte
	for i := range salt {
		salt[i] = byte(255 - i)
	}
	publicMessage := buildPublicMessage(salt, 12345, identity.UserID)
	authHash := computeAuthHash(spec, identity.Secret, publicMessage)
	raw := assembleDataFrame(salt, 12345, identity.UserID, authHash)

	frame, err := parseDataFrame(raw[:])
	if err != nil {
		t.Fatalf("parseDataFrame returned error: %v", err)
	}
	if frame.salt != salt {
		t.Fatal("parsed salt does not match")
	}
	if frame.timestamp != 12345 {
		t.Fatalf("parsed timestamp = %d, want 12345", frame.timestamp)
	}
	if frame.userID != identity.UserID {
		t.Fatal("parsed user id does not match")
	}
	if frame.authHash != authHash {
		t.Fatal("parsed auth hash does not match")
	}
	if frame.marshal() != raw {
		t.Fatal("round-trip frame differs")
	}

	if _, err := parseDataFrame(raw[:DataFrameSize-1]); err == nil {
		t.Fatal("expected short frame error")
	}
}

// TestHashSpecRejectsUnsupportedAlgorithm 检查未知算法被拒绝。
func TestHashSpecRejectsUnsupportedAlgorithm(t *testing.T) {
	for _, name := range []string{"md5", "sha1", "sha3-224"} {
		if _, err := NewHashSpec(name); err == nil {
			t.Fatalf("expected error for %q", name)
		}
	}
}

// TestTimestampWithin 检查 ACCEPT_TIME 窗口边界。
func TestTimestampWithin(t *testing.T) {
	now := time.Unix(1700000000, 0)
	accept := 60 * time.Second
	if !timestampWithin(1700000000, now, accept) {
		t.Fatal("current timestamp should be accepted")
	}
	if !timestampWithin(1700000060, now, accept) {
		t.Fatal("upper boundary should be accepted")
	}
	if timestampWithin(1700000061, now, accept) {
		t.Fatal("timestamp beyond upper boundary should be rejected")
	}
	if !timestampWithin(1699999940, now, accept) {
		t.Fatal("lower boundary should be accepted")
	}
	if timestampWithin(1699999939, now, accept) {
		t.Fatal("timestamp beyond lower boundary should be rejected")
	}
	if timestampWithin(1700000000, now, 0) {
		t.Fatal("zero accept window should be rejected")
	}
	if timestampWithin(1700000000, now, -time.Second) {
		t.Fatal("negative accept window should be rejected")
	}
}
