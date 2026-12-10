package asp

import (
	"crypto/hmac"
	"encoding/binary"
	"fmt"
)

const (
	// SaltSize 是 RANDOM_SALT 字段长度。
	SaltSize = 64
	// TimestampSize 是 UNIX_TIMESTAMP 字段长度。
	TimestampSize = 8
	// UserIDSize 是 USER_ID 字段长度。
	UserIDSize = 8
	// PublicMessageSize 是 PUBLIC_MESSAGE 长度。
	PublicMessageSize = SaltSize + TimestampSize + UserIDSize
	// AuthHashSize 是 AUTH_HASH 字段长度。
	AuthHashSize = 32
	// DataFrameSize 是完整 DATA_FRAME 长度。
	DataFrameSize = PublicMessageSize + AuthHashSize
)

const (
	// 帧内字段偏移，全部由字段长度推导。
	saltOffset      = 0
	timestampOffset = saltOffset + SaltSize
	userIDOffset    = timestampOffset + TimestampSize
	authHashOffset  = userIDOffset + UserIDSize
)

const (
	// labelMainSecret 是 MAIN_SECRET 的域分离标签。
	labelMainSecret = "USER_SECRET_DATA"
	// labelAuthVersion 是 AUTH_HASH 的协议版本标签。
	labelAuthVersion = "ASPv1"
	// labelUserIDPrefix 是 USER_ID 派生消息的域分离标签。
	labelUserIDPrefix = "ALLOWED_USER_NAME"
	// labelSeparator 分隔域分离标签与用户名。
	labelSeparator = "-"
)

// dataFrame 是解析后的 ASP 认证帧。
type dataFrame struct {
	salt      [SaltSize]byte
	timestamp uint64
	userID    uint64
	authHash  [AuthHashSize]byte
}

// marshal 把认证帧序列化为固定长度字节序列。
func (f dataFrame) marshal() [DataFrameSize]byte {
	return assembleDataFrame(f.salt, f.timestamp, f.userID, f.authHash)
}

// parseDataFrame 从固定长度字节序列解析认证帧。
// 调用方总是传入固定长度数组；长度检查保留给测试与未来可变输入。
func parseDataFrame(raw []byte) (dataFrame, error) {
	if len(raw) != DataFrameSize {
		return dataFrame{}, fmt.Errorf("invalid ASP frame size %d, want %d", len(raw), DataFrameSize)
	}

	var fixed [DataFrameSize]byte
	copy(fixed[:], raw)
	return decodeDataFrame(fixed), nil
}

// decodeDataFrame 从固定长度数组中解析认证帧。
func decodeDataFrame(raw [DataFrameSize]byte) dataFrame {
	var frame dataFrame
	copy(frame.salt[:], raw[saltOffset:timestampOffset])
	frame.timestamp = binary.BigEndian.Uint64(raw[timestampOffset:userIDOffset])
	frame.userID = binary.BigEndian.Uint64(raw[userIDOffset:authHashOffset])
	copy(frame.authHash[:], raw[authHashOffset:DataFrameSize])
	return frame
}

// buildPublicMessage 按协议顺序拼装 PUBLIC_MESSAGE。
func buildPublicMessage(salt [SaltSize]byte, timestamp, userID uint64) [PublicMessageSize]byte {
	var message [PublicMessageSize]byte
	copy(message[saltOffset:timestampOffset], salt[:])
	binary.BigEndian.PutUint64(message[timestampOffset:userIDOffset], timestamp)
	binary.BigEndian.PutUint64(message[userIDOffset:authHashOffset], userID)
	return message
}

// computeAuthHash 计算截断到 AUTH_HASH 长度的 HMAC。
func computeAuthHash(spec HashSpec, mainSecret []byte, publicMessage [PublicMessageSize]byte) [AuthHashSize]byte {
	mac := hmac.New(spec.New, mainSecret)
	mac.Write(publicMessage[:])
	mac.Write([]byte(labelAuthVersion))

	var authHash [AuthHashSize]byte
	copy(authHash[:], mac.Sum(nil)[:AuthHashSize])
	return authHash
}

// assembleDataFrame 把各字段拼装为完整 DATA_FRAME。
func assembleDataFrame(salt [SaltSize]byte, timestamp, userID uint64, authHash [AuthHashSize]byte) [DataFrameSize]byte {
	publicMessage := buildPublicMessage(salt, timestamp, userID)

	var raw [DataFrameSize]byte
	copy(raw[:PublicMessageSize], publicMessage[:])
	copy(raw[authHashOffset:DataFrameSize], authHash[:])
	return raw
}
