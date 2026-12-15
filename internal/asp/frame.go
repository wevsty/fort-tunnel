package asp

import (
	"crypto/hmac"
	"encoding/binary"
	"fmt"

	"fort-tunnel/internal/hashspec"
)

const (
	// SaltSize 是 CLIENT_RANDOM_SALT 字段长度。
	SaltSize = 64
	// TimestampSize 是 UNIX_TIMESTAMP 字段长度。
	TimestampSize = 8
	// UserIDSize 是 USER_ID 字段长度。
	UserIDSize = 8
	// PublicMessageSize 是 PUBLIC_MESSAGE 长度。
	PublicMessageSize = SaltSize + TimestampSize + UserIDSize
	// AuthHMACSize 是 AUTH_HMAC 字段长度。
	AuthHMACSize = 32
	// AuthFrameSize 是完整 AUTH_FRAME 长度。
	AuthFrameSize = PublicMessageSize + AuthHMACSize
)

const (
	// ProtocolTag 是 ASP v2 的协议域分离标签。
	ProtocolTag = "ASP-v2"
	// labelMainSecret 是 MAIN_SECRET 的域分离标签。
	labelMainSecret = "USER_SECRET_DATA"
	// labelUserIDPrefix 是 USER_ID 派生消息的域分离标签。
	labelUserIDPrefix = "ALLOWED_USER_NAME"
	// labelSeparator 分隔域分离标签与用户名。
	labelSeparator = "-"
)

const (
	// 帧内字段偏移，全部由字段长度推导。
	saltOffset      = 0
	timestampOffset = saltOffset + SaltSize
	userIDOffset    = timestampOffset + TimestampSize
	authHMACOffset  = userIDOffset + UserIDSize
)

// authFrame 是解析后的 ASP 认证帧。
type authFrame struct {
	salt      [SaltSize]byte
	timestamp uint64
	userID    uint64
	authHMAC  [AuthHMACSize]byte
}

// marshal 把认证帧序列化为固定长度字节序列。
func (f authFrame) marshal() [AuthFrameSize]byte {
	return assembleAuthFrame(f.salt, f.timestamp, f.userID, f.authHMAC)
}

// parseAuthFrame 从固定长度字节序列解析认证帧。
// 调用方总是传入固定长度数组；长度检查保留给测试与未来可变输入。
func parseAuthFrame(raw []byte) (authFrame, error) {
	if len(raw) != AuthFrameSize {
		return authFrame{}, fmt.Errorf("invalid ASP frame size %d, want %d", len(raw), AuthFrameSize)
	}

	var fixed [AuthFrameSize]byte
	copy(fixed[:], raw)
	return decodeAuthFrame(fixed), nil
}

// decodeAuthFrame 从固定长度数组中解析认证帧。
func decodeAuthFrame(raw [AuthFrameSize]byte) authFrame {
	var frame authFrame
	copy(frame.salt[:], raw[saltOffset:timestampOffset])
	frame.timestamp = binary.BigEndian.Uint64(raw[timestampOffset:userIDOffset])
	frame.userID = binary.BigEndian.Uint64(raw[userIDOffset:authHMACOffset])
	copy(frame.authHMAC[:], raw[authHMACOffset:AuthFrameSize])
	return frame
}

// buildPublicMessage 按协议顺序拼装 PUBLIC_MESSAGE。
func buildPublicMessage(salt [SaltSize]byte, timestamp, userID uint64) [PublicMessageSize]byte {
	var message [PublicMessageSize]byte
	copy(message[saltOffset:timestampOffset], salt[:])
	binary.BigEndian.PutUint64(message[timestampOffset:userIDOffset], timestamp)
	binary.BigEndian.PutUint64(message[userIDOffset:authHMACOffset], userID)
	return message
}

// computeAuthHMAC 计算截断到 AUTH_HMAC 长度的 HMAC。
func computeAuthHMAC(spec hashspec.Spec, mainSecret []byte, publicMessage [PublicMessageSize]byte) [AuthHMACSize]byte {
	mac := hmac.New(spec.New, mainSecret)
	mac.Write(publicMessage[:])
	mac.Write([]byte(ProtocolTag))

	var authHMAC [AuthHMACSize]byte
	copy(authHMAC[:], mac.Sum(nil)[:AuthHMACSize])
	return authHMAC
}

// assembleAuthFrame 把各字段拼装为完整 AUTH_FRAME。
func assembleAuthFrame(salt [SaltSize]byte, timestamp, userID uint64, authHMAC [AuthHMACSize]byte) [AuthFrameSize]byte {
	publicMessage := buildPublicMessage(salt, timestamp, userID)

	var raw [AuthFrameSize]byte
	copy(raw[:PublicMessageSize], publicMessage[:])
	copy(raw[authHMACOffset:AuthFrameSize], authHMAC[:])
	return raw
}
