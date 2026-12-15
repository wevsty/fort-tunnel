package hasp

import (
	"crypto/hmac"
	"encoding/binary"
	"io"

	"fort-tunnel/internal/hashspec"
)

const (
	// SaltSize 是 CLIENT_RANDOM_SALT 与 SERVER_RANDOM_SALT 字段长度。
	SaltSize = 64
	// UserIDSize 是 USER_ID 字段长度。
	UserIDSize = 8
	// HMACSize 是各 HMAC 字段长度。
	HMACSize = 32
	// HelloSize 是 HANDSHAKE_HELLO 长度。
	HelloSize = SaltSize + UserIDSize + HMACSize
	// ChallengeSize 是 HANDSHAKE_CHALLENGE 长度。
	ChallengeSize = SaltSize + HMACSize
	// ResponseSize 是 HANDSHAKE_RESPONSE 长度。
	ResponseSize = HMACSize
	// ProtocolTag 是 HASP v2 的协议域分离标签。
	ProtocolTag = "HASP-v2"
)

const (
	// 消息内字段偏移，全部由字段长度推导。
	helloUserIDOffset = SaltSize
	helloHMACOffset   = SaltSize + UserIDSize
	challengeHMACOff  = SaltSize
)

// hello 是解析后的 HANDSHAKE_HELLO。
type hello struct {
	salt   [SaltSize]byte
	userID uint64
	hmac   [HMACSize]byte
}

// challenge 是解析后的 HANDSHAKE_CHALLENGE。
type challenge struct {
	salt [SaltSize]byte
	hmac [HMACSize]byte
}

// assembleHello 按协议顺序拼装 HANDSHAKE_HELLO。
func assembleHello(salt [SaltSize]byte, userID uint64, mac [HMACSize]byte) [HelloSize]byte {
	var raw [HelloSize]byte
	copy(raw[:SaltSize], salt[:])
	binary.BigEndian.PutUint64(raw[helloUserIDOffset:helloHMACOffset], userID)
	copy(raw[helloHMACOffset:HelloSize], mac[:])
	return raw
}

// decodeHello 从固定长度数组解析 HANDSHAKE_HELLO。
func decodeHello(raw [HelloSize]byte) hello {
	var decoded hello
	copy(decoded.salt[:], raw[:helloUserIDOffset])
	decoded.userID = binary.BigEndian.Uint64(raw[helloUserIDOffset:helloHMACOffset])
	copy(decoded.hmac[:], raw[helloHMACOffset:HelloSize])
	return decoded
}

// assembleChallenge 按协议顺序拼装 HANDSHAKE_CHALLENGE。
func assembleChallenge(salt [SaltSize]byte, mac [HMACSize]byte) [ChallengeSize]byte {
	var raw [ChallengeSize]byte
	copy(raw[:SaltSize], salt[:])
	copy(raw[challengeHMACOff:ChallengeSize], mac[:])
	return raw
}

// decodeChallenge 从固定长度数组解析 HANDSHAKE_CHALLENGE。
func decodeChallenge(raw [ChallengeSize]byte) challenge {
	var decoded challenge
	copy(decoded.salt[:], raw[:SaltSize])
	copy(decoded.hmac[:], raw[challengeHMACOff:ChallengeSize])
	return decoded
}

// assembleResponse 构造 HANDSHAKE_RESPONSE。
func assembleResponse(mac [HMACSize]byte) [ResponseSize]byte {
	return mac
}

// writeUserID 把 USER_ID 按 big-endian uint64 写入 HMAC。
func writeUserID(w io.Writer, userID uint64) {
	var raw [UserIDSize]byte
	binary.BigEndian.PutUint64(raw[:], userID)
	_, _ = w.Write(raw[:])
}

// computeHelloHMAC 计算 CLIENT_HELLO_HMAC。
func computeHelloHMAC(spec hashspec.Spec, secret []byte, salt [SaltSize]byte, userID uint64) [HMACSize]byte {
	mac := hmac.New(spec.New, secret)
	mac.Write(salt[:])
	writeUserID(mac, userID)
	mac.Write([]byte(ProtocolTag))
	mac.Write([]byte("-CLIENT-HELLO"))
	var out [HMACSize]byte
	copy(out[:], mac.Sum(nil)[:HMACSize])
	return out
}

// computeChallengeHMAC 计算 SERVER_CHALLENGE_HMAC。
func computeChallengeHMAC(
	spec hashspec.Spec,
	secret []byte,
	clientSalt [SaltSize]byte,
	serverSalt [SaltSize]byte,
	userID uint64,
) [HMACSize]byte {
	mac := hmac.New(spec.New, secret)
	mac.Write(clientSalt[:])
	mac.Write(serverSalt[:])
	writeUserID(mac, userID)
	mac.Write([]byte(ProtocolTag))
	mac.Write([]byte("-SERVER-CHALLENGE"))
	var out [HMACSize]byte
	copy(out[:], mac.Sum(nil)[:HMACSize])
	return out
}

// computeResponseHMAC 计算 CLIENT_RESPONSE_HMAC。
func computeResponseHMAC(
	spec hashspec.Spec,
	secret []byte,
	clientSalt [SaltSize]byte,
	serverSalt [SaltSize]byte,
	userID uint64,
) [HMACSize]byte {
	mac := hmac.New(spec.New, secret)
	mac.Write(clientSalt[:])
	mac.Write(serverSalt[:])
	writeUserID(mac, userID)
	mac.Write([]byte(ProtocolTag))
	mac.Write([]byte("-CLIENT-RESPONSE"))
	var out [HMACSize]byte
	copy(out[:], mac.Sum(nil)[:HMACSize])
	return out
}
