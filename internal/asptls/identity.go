package asptls

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"time"

	"fort-tunnel/internal/asp"
)

const (
	// LabelTLSIdentitySalt 是 ASPTLS 身份派生的 HKDF salt。
	LabelTLSIdentitySalt = "ASPTLS-v1-salt"
	// LabelTLSIdentityInfo 是 ASPTLS 身份派生的 HKDF info 前缀。
	LabelTLSIdentityInfo = "ASPTLS-v1-info"

	// identityCommonName 是证书主体与签发者名称。
	identityCommonName = "tunnel-identity"
	// identityServerName 是证书 DNS 名称与 TLS ServerName。
	identityServerName = "tunnel.local"
	// identitySerialNumber 是协议固定的证书序列号。
	identitySerialNumber = 1
)

var (
	// identityNotBefore 是协议固定的证书生效时间。
	identityNotBefore = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	// identityNotAfter 是协议固定的证书失效时间。
	identityNotAfter = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
)

// Credentials 是单个用户派生出的证书与信任根。
type Credentials struct {
	Certificate tls.Certificate
	Roots       *x509.CertPool
}

// BuildCredentials 从 MAIN_SECRET 与 USER_ID 确定性派生 Ed25519 证书。
// 客户端与服务端对同一用户会得到逐字节相同的 DER。
func BuildCredentials(spec asp.HashSpec, identity asp.Identity) (*Credentials, error) {
	if spec.New == nil || spec.Size < asp.AuthHashSize {
		return nil, fmt.Errorf("invalid hash spec")
	}
	if len(identity.Secret) == 0 {
		return nil, fmt.Errorf("identity secret is empty")
	}

	info := make([]byte, 0, len(LabelTLSIdentityInfo)+8)
	info = append(info, LabelTLSIdentityInfo...)
	info = binary.BigEndian.AppendUint64(info, identity.UserID)

	seed, err := hkdf.Key(spec.New, identity.Secret, []byte(LabelTLSIdentitySalt), string(info), ed25519.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("derive ASPTLS identity seed: %w", err)
	}

	privateKey := ed25519.NewKeyFromSeed(seed)
	template := identityTemplate()
	der, err := x509.CreateCertificate(rand.Reader, template, template, privateKey.Public(), privateKey)
	if err != nil {
		return nil, fmt.Errorf("create ASPTLS identity certificate: %w", err)
	}

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse ASPTLS identity certificate: %w", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	return &Credentials{
		Certificate: tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  privateKey,
			Leaf:        leaf,
		},
		Roots: pool,
	}, nil
}

// identityTemplate 返回协议固定的证书模板。
func identityTemplate() *x509.Certificate {
	return &x509.Certificate{
		Subject:               pkix.Name{CommonName: identityCommonName},
		Issuer:                pkix.Name{CommonName: identityCommonName},
		DNSNames:              []string{identityServerName},
		SerialNumber:          big.NewInt(identitySerialNumber),
		NotBefore:             identityNotBefore,
		NotAfter:              identityNotAfter,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
	}
}

// curvePreferences 是 ASPTLS 固定使用的密钥交换组。
// 当前直接使用 Go 提供的最强混合组 SecP384r1MLKEM1024（P-384 + ML-KEM-1024）。
// 项目尚未发布，不存在旧客户端兼容负担；如需回退能力，再加入 tls.X25519MLKEM768 或 tls.X25519。
var curvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}

// clientTLSConfig 构造 ASPTLS 客户端 TLS 1.3 配置。
func clientTLSConfig(credentials *Credentials) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         identityServerName,
		RootCAs:            credentials.Roots,
		Certificates:       []tls.Certificate{credentials.Certificate},
		CurvePreferences:   curvePreferences,
		ClientSessionCache: nil,
	}
}

// serverTLSConfig 构造 ASPTLS 服务端 TLS 1.3 双向认证配置。
func serverTLSConfig(credentials *Credentials) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{credentials.Certificate},
		ClientCAs:              credentials.Roots,
		ClientAuth:             tls.RequireAndVerifyClientCert,
		CurvePreferences:       curvePreferences,
		SessionTicketsDisabled: true,
	}
}
