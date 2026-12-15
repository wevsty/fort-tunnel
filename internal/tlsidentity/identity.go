package tlsidentity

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

	"fort-tunnel/internal/hashspec"
)

const (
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

// Credentials 是从 MAIN_SECRET 派生出的证书与信任根。
type Credentials struct {
	Certificate tls.Certificate
	Roots       *x509.CertPool
}

// Build 按协议标签从 MAIN_SECRET 与 USER_ID 确定性派生 Ed25519 证书。
// 两端对同一用户、同一标签会得到逐字节相同的 DER。
func Build(spec hashspec.Spec, protocolTag string, mainSecret []byte, userID uint64) (*Credentials, error) {
	if !spec.Valid() {
		return nil, fmt.Errorf("invalid hash spec")
	}
	if protocolTag == "" {
		return nil, fmt.Errorf("protocol tag is empty")
	}
	if len(mainSecret) == 0 {
		return nil, fmt.Errorf("identity secret is empty")
	}

	salt := []byte(protocolTag + "-salt")
	info := make([]byte, 0, len(protocolTag)+len("-info-")+8)
	info = append(info, protocolTag...)
	info = append(info, "-info-"...)
	info = binary.BigEndian.AppendUint64(info, userID)

	// 固定派生 32 字节，参数均已校验，hkdf.Key 不会返回错误。
	seed, _ := hkdf.Key(spec.New, mainSecret, salt, string(info), ed25519.SeedSize)

	privateKey := ed25519.NewKeyFromSeed(seed)
	template := identityTemplate()
	// 模板与 Ed25519 密钥均由内部构造，CreateCertificate 不会返回错误。
	der, _ := x509.CreateCertificate(rand.Reader, template, template, privateKey.Public(), privateKey)

	// der 由上一行在内部生成，必然可以解析。
	leaf, _ := x509.ParseCertificate(der)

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

// curvePreferences 是派生身份协议固定使用的密钥交换组。
var curvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}

// ClientConfig 构造双向派生证书客户端 TLS 1.3 配置。
func ClientConfig(credentials *Credentials) *tls.Config {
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

// ServerConfig 构造双向派生证书服务端 TLS 1.3 配置。
func ServerConfig(credentials *Credentials) *tls.Config {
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
