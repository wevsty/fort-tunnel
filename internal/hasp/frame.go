package hasp

import (
	"crypto/hmac"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"fort-tunnel/internal/hashspec"
)

const (
	// SaltSize 是 CLIENT_RANDOM_SALT 和 SERVER_RANDOM_SALT 字段长度。
	SaltSize = 64
	// HMACSize 是各 HMAC 字段长度。
	HMACSize = 32
	// MaxUserNameLength 是 USER_NAME 允许的最大 UTF-8 字节长度。
	MaxUserNameLength = 255
	// ChallengeSize 是 HANDSHAKE_CHALLENGE 帧长度。
	ChallengeSize = SaltSize + HMACSize
	// ResponseSize 是 HANDSHAKE_RESPONSE 帧长度。
	ResponseSize = HMACSize
	// ProtocolTag 是 HASP v3 的协议域分离标签。
	ProtocolTag = "HASP-v3"
)

const (
	// fixedAuthDataSize 是 CLIENT_RANDOM_SALT 与 CLIENT_HELLO_HMAC 组成的固定部分长度。
	fixedAuthDataSize = SaltSize + HMACSize
	// challengeHMACOffset 是 CHALLENGE 帧中 HMAC 字段起始偏移。
	challengeHMACOffset = SaltSize
)

// errInvalidHello 表示 HELLO 帧中的用户名长度或编码不合法。
var errInvalidHello = errors.New("invalid HASP hello")

// hello 是解析后的 HANDSHAKE_HELLO。
type hello struct {
	salt     [SaltSize]byte
	hmac     [HMACSize]byte
	userName string
}

// assembleHello 按协议顺序拼装变长 HANDSHAKE_HELLO。
func assembleHello(salt [SaltSize]byte, userName string, mac [HMACSize]byte) []byte {
	raw := make([]byte, 0, fixedAuthDataSize+1+len(userName))
	raw = append(raw, salt[:]...)
	raw = append(raw, mac[:]...)
	raw = append(raw, userNameLengthByte(userName))
	raw = append(raw, userName...)
	return raw
}

// userNameLengthByte 返回已校验 USER_NAME 的单字节长度。
func userNameLengthByte(userName string) byte {
	// #nosec G115 -- 调用方已校验 USER_NAME 长度在 1..255 字节范围内。
	return byte(len(userName))
}

// readHello 从流中精确读取 HANDSHAKE_HELLO，并校验用户名字段。
func readHello(r io.Reader) (hello, error) {
	var fixed [fixedAuthDataSize]byte
	if _, err := io.ReadFull(r, fixed[:]); err != nil {
		return hello{}, err
	}
	var length [1]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return hello{}, err
	}
	if length[0] == 0 {
		return hello{}, errInvalidHello
	}
	userName := make([]byte, int(length[0]))
	if _, err := io.ReadFull(r, userName); err != nil {
		return hello{}, err
	}
	if !utf8.Valid(userName) {
		return hello{}, errInvalidHello
	}

	var decoded hello
	copy(decoded.salt[:], fixed[:SaltSize])
	copy(decoded.hmac[:], fixed[SaltSize:fixedAuthDataSize])
	decoded.userName = string(userName)
	return decoded, nil
}

// assembleChallenge 按协议顺序拼装 HANDSHAKE_CHALLENGE。
func assembleChallenge(salt [SaltSize]byte, mac [HMACSize]byte) [ChallengeSize]byte {
	var raw [ChallengeSize]byte
	copy(raw[:SaltSize], salt[:])
	copy(raw[challengeHMACOffset:ChallengeSize], mac[:])
	return raw
}

// decodeChallenge 从固定长度原始帧解析 HANDSHAKE_CHALLENGE。
func decodeChallenge(raw [ChallengeSize]byte) challenge {
	var decoded challenge
	copy(decoded.salt[:], raw[:SaltSize])
	copy(decoded.hmac[:], raw[challengeHMACOffset:ChallengeSize])
	return decoded
}

// challenge 是解析后的 HANDSHAKE_CHALLENGE。
type challenge struct {
	salt [SaltSize]byte
	hmac [HMACSize]byte
}

// assembleResponse 构造 HANDSHAKE_RESPONSE。
func assembleResponse(mac [HMACSize]byte) [ResponseSize]byte {
	return mac
}

// validateUserName 检查 USER_NAME 是否满足协议的长度和 UTF-8 要求。
func validateUserName(userName string) error {
	if userName == "" {
		return fmt.Errorf("user name is empty")
	}
	if len(userName) > MaxUserNameLength {
		return fmt.Errorf("user name must not exceed %d bytes", MaxUserNameLength)
	}
	if !utf8.ValidString(userName) {
		return fmt.Errorf("user name is not valid UTF-8")
	}
	return nil
}

// writeUserName 把 USER_NAME_LENGTH 和 USER_NAME 写入 HMAC 转录。
func writeUserName(w io.Writer, userName string) {
	_, _ = w.Write([]byte{userNameLengthByte(userName)})
	_, _ = w.Write([]byte(userName))
}

// writeSharedSalt 把双方随机盐和用户名写入 HMAC 转录。
func writeSharedSalt(
	w io.Writer,
	clientSalt [SaltSize]byte,
	serverSalt [SaltSize]byte,
	userName string,
) {
	_, _ = w.Write(clientSalt[:])
	_, _ = w.Write(serverSalt[:])
	writeUserName(w, userName)
}

// computeHelloHMAC 计算 CLIENT_HELLO_HMAC。
func computeHelloHMAC(
	spec hashspec.Spec,
	secret []byte,
	salt [SaltSize]byte,
	userName string,
) [HMACSize]byte {
	mac := hmac.New(spec.New, secret)
	mac.Write(salt[:])
	writeUserName(mac, userName)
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
	userName string,
) [HMACSize]byte {
	mac := hmac.New(spec.New, secret)
	writeSharedSalt(mac, clientSalt, serverSalt, userName)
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
	userName string,
) [HMACSize]byte {
	mac := hmac.New(spec.New, secret)
	writeSharedSalt(mac, clientSalt, serverSalt, userName)
	mac.Write([]byte(ProtocolTag))
	mac.Write([]byte("-CLIENT-RESPONSE"))
	var out [HMACSize]byte
	copy(out[:], mac.Sum(nil)[:HMACSize])
	return out
}
