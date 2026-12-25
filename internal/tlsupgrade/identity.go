package tlsupgrade

import (
	"crypto/sha256"
	"fmt"

	"fort-tunnel/internal/hashspec"
	"fort-tunnel/internal/identity"
	"fort-tunnel/internal/tlsidentity"
)

// CertificateIdentity 表示 TLS 证书派生使用的用户身份字段。
type CertificateIdentity string

const (
	// CertificateIdentityUserID 使用 USER_ID(8, BE) 参与证书派生。
	CertificateIdentityUserID CertificateIdentity = "user_id"
	// CertificateIdentityUserName 使用 USER_NAME 原始 UTF-8 字节参与证书派生。
	CertificateIdentityUserName CertificateIdentity = "user_name"
)

// validateCertificateIdentity 检查证书身份字段配置。
func validateCertificateIdentity(value CertificateIdentity) error {
	switch value {
	case CertificateIdentityUserID, CertificateIdentityUserName:
		return nil
	default:
		return fmt.Errorf("invalid certificate identity %q", value)
	}
}

// buildCredentials 按指定身份字段派生 TLS 证书与信任根。
func buildCredentials(
	spec hashspec.Spec,
	protocolTag string,
	subject CertificateIdentity,
	user identity.Identity,
) (*tlsidentity.Credentials, error) {
	switch subject {
	case CertificateIdentityUserID:
		return tlsidentity.Build(spec, protocolTag, user.Secret, user.UserID)
	case CertificateIdentityUserName:
		return tlsidentity.BuildWithUserName(spec, protocolTag, user.Secret, user.Name)
	default:
		return nil, fmt.Errorf("invalid certificate identity %q", subject)
	}
}

// certificateCacheKey 生成包含用户名与主密钥摘要的证书配置缓存键。
// 用户名相同但密钥轮换时也会派生新的证书配置。
func certificateCacheKey(subject CertificateIdentity, user identity.Identity) string {
	digest := sha256.New()
	digest.Write([]byte(subject))
	digest.Write([]byte{0})
	digest.Write([]byte(user.Name))
	digest.Write([]byte{0})
	digest.Write(user.Secret)
	return string(digest.Sum(nil))
}
