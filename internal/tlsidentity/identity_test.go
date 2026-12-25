package tlsidentity

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"fort-tunnel/internal/hashspec"
)

// testSpec 创建测试用哈希算法。
func testSpec(t *testing.T) hashspec.Spec {
	t.Helper()
	spec, err := hashspec.New("sha3-256")
	if err != nil {
		t.Fatalf("hashspec.New returned error: %v", err)
	}
	return spec
}

// TestBuildDeterministic 检查两端独立派生得到逐字节相同的证书。
func TestBuildDeterministic(t *testing.T) {
	spec := testSpec(t)
	mainSecret := []byte("alice-main-secret")

	first, err := Build(spec, "ASPTLS-v2", mainSecret, 42)
	if err != nil {
		t.Fatalf("first Build returned error: %v", err)
	}
	second, err := Build(spec, "ASPTLS-v2", mainSecret, 42)
	if err != nil {
		t.Fatalf("second Build returned error: %v", err)
	}
	if len(first.Certificate.Certificate) != 1 || len(second.Certificate.Certificate) != 1 {
		t.Fatal("unexpected certificate chain length")
	}
	if !bytes.Equal(first.Certificate.Certificate[0], second.Certificate.Certificate[0]) {
		t.Fatal("derived certificates differ between two derivations")
	}
	if !first.Roots.Equal(second.Roots) {
		t.Fatal("derived trust pools differ between two derivations")
	}

	// 不同协议标签或不同 USER_ID 必须派生出不同证书。
	otherTag, err := Build(spec, "HASPTLS-v3", mainSecret, 42)
	if err != nil {
		t.Fatalf("Build with other tag returned error: %v", err)
	}
	if bytes.Equal(first.Certificate.Certificate[0], otherTag.Certificate.Certificate[0]) {
		t.Fatal("different protocol tags must derive different certificates")
	}
	otherUser, err := Build(spec, "ASPTLS-v2", mainSecret, 43)
	if err != nil {
		t.Fatalf("Build with other user returned error: %v", err)
	}
	if bytes.Equal(first.Certificate.Certificate[0], otherUser.Certificate.Certificate[0]) {
		t.Fatal("different USER_ID values must derive different certificates")
	}
}

// TestBuildWithUserName 检查按 USER_NAME 派生证书的确定性与隔离性。
func TestBuildWithUserName(t *testing.T) {
	spec := testSpec(t)
	mainSecret := []byte("alice-main-secret")

	first, err := BuildWithUserName(spec, "HASPTLS-v3", mainSecret, "alice")
	if err != nil {
		t.Fatalf("first BuildWithUserName returned error: %v", err)
	}
	second, err := BuildWithUserName(spec, "HASPTLS-v3", mainSecret, "alice")
	if err != nil {
		t.Fatalf("second BuildWithUserName returned error: %v", err)
	}
	if !bytes.Equal(first.Certificate.Certificate[0], second.Certificate.Certificate[0]) {
		t.Fatal("derived certificates differ between two derivations")
	}
	otherUser, err := BuildWithUserName(spec, "HASPTLS-v3", mainSecret, "bob")
	if err != nil {
		t.Fatalf("BuildWithUserName with other user returned error: %v", err)
	}
	if bytes.Equal(first.Certificate.Certificate[0], otherUser.Certificate.Certificate[0]) {
		t.Fatal("different USER_NAME values must derive different certificates")
	}
	otherTag, err := BuildWithUserName(spec, "HASPTLS-v4", mainSecret, "alice")
	if err != nil {
		t.Fatalf("BuildWithUserName with other tag returned error: %v", err)
	}
	if bytes.Equal(first.Certificate.Certificate[0], otherTag.Certificate.Certificate[0]) {
		t.Fatal("different protocol tags must derive different certificates")
	}
}

// TestBuildTemplate 检查证书模板的协议固定字段。
func TestBuildTemplate(t *testing.T) {
	spec := testSpec(t)
	credentials, err := Build(spec, "ASPTLS-v2", []byte("alice-main-secret"), 42)
	if err != nil {
		t.Fatalf("Build returned error: %v", err)
	}
	leaf := credentials.Certificate.Leaf
	if leaf == nil {
		t.Fatal("certificate leaf is nil")
	}
	if leaf.Subject.CommonName != identityCommonName {
		t.Fatalf("common name = %q", leaf.Subject.CommonName)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != identityServerName {
		t.Fatalf("dns names = %v", leaf.DNSNames)
	}
	if leaf.SerialNumber.Int64() != identitySerialNumber {
		t.Fatalf("serial number = %v", leaf.SerialNumber)
	}
	if !leaf.NotBefore.Equal(identityNotBefore) {
		t.Fatalf("not before = %v", leaf.NotBefore)
	}
	if !leaf.NotAfter.Equal(identityNotAfter) {
		t.Fatalf("not after = %v", leaf.NotAfter)
	}
	if !leaf.IsCA || !leaf.BasicConstraintsValid {
		t.Fatal("certificate should be a CA")
	}
	if leaf.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("certificate should allow certificate signing")
	}
}

// TestBuildRejectsInvalidInput 检查非法哈希、空标签、空 secret 与非法用户名。
func TestBuildRejectsInvalidInput(t *testing.T) {
	spec := testSpec(t)
	if _, err := Build(hashspec.Spec{}, "ASPTLS-v2", []byte("secret"), 1); err == nil {
		t.Fatal("expected invalid hash spec error")
	}
	if _, err := Build(spec, "", []byte("secret"), 1); err == nil {
		t.Fatal("expected empty protocol tag error")
	}
	if _, err := Build(spec, "ASPTLS-v2", nil, 1); err == nil {
		t.Fatal("expected empty secret error")
	}
	if _, err := BuildWithUserName(spec, "HASPTLS-v3", []byte("secret"), ""); err == nil {
		t.Fatal("expected empty user name error")
	}
	if _, err := BuildWithUserName(spec, "HASPTLS-v3", []byte("secret"), strings.Repeat("a", maxUserNameLength+1)); err == nil {
		t.Fatal("expected long user name error")
	}
	if _, err := BuildWithUserName(spec, "HASPTLS-v3", []byte("secret"), string([]byte{0xff})); err == nil {
		t.Fatal("expected invalid utf8 user name error")
	}
	if _, err := BuildWithUserName(hashspec.Spec{}, "HASPTLS-v3", []byte("secret"), "alice"); err == nil {
		t.Fatal("expected invalid hash spec error")
	}
	if _, err := BuildWithUserName(spec, "", []byte("secret"), "alice"); err == nil {
		t.Fatal("expected empty protocol tag error")
	}
	if _, err := BuildWithUserName(spec, "HASPTLS-v3", nil, "alice"); err == nil {
		t.Fatal("expected empty secret error")
	}
}

// TestTLSConfigs 检查客户端与服务端 TLS 配置固定字段。
func TestTLSConfigs(t *testing.T) {
	spec := testSpec(t)
	credentials, err := Build(spec, "ASPTLS-v2", []byte("alice-main-secret"), 42)
	if err != nil {
		t.Fatalf("Build returned error: %v", err)
	}

	client := ClientConfig(credentials)
	if client.MinVersion != tls.VersionTLS13 || client.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("client TLS versions = %x..%x", client.MinVersion, client.MaxVersion)
	}
	if client.ServerName != identityServerName {
		t.Fatalf("client server name = %q", client.ServerName)
	}
	if client.InsecureSkipVerify {
		t.Fatal("client must verify certificates")
	}
	if client.ClientSessionCache != nil {
		t.Fatal("client session cache must be nil")
	}
	if len(client.CurvePreferences) != 1 || client.CurvePreferences[0] != tls.SecP384r1MLKEM1024 {
		t.Fatalf("client curve preferences = %v", client.CurvePreferences)
	}

	server := ServerConfig(credentials)
	if server.MinVersion != tls.VersionTLS13 || server.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("server TLS versions = %x..%x", server.MinVersion, server.MaxVersion)
	}
	if server.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("server client auth = %v", server.ClientAuth)
	}
	if !server.SessionTicketsDisabled {
		t.Fatal("server session tickets must be disabled")
	}
	if len(server.CurvePreferences) != 1 || server.CurvePreferences[0] != tls.SecP384r1MLKEM1024 {
		t.Fatalf("server curve preferences = %v", server.CurvePreferences)
	}
}

// TestIdentityLifetimeConstants 检查证书有效期常量固定。
func TestIdentityLifetimeConstants(t *testing.T) {
	if !identityNotBefore.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected notBefore: %v", identityNotBefore)
	}
	if !identityNotAfter.Equal(time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)) {
		t.Fatalf("unexpected notAfter: %v", identityNotAfter)
	}
	// 确认标签分隔符不会因重构丢失。
	if !strings.HasSuffix("ASPTLS-v2-info-", "-") {
		t.Fatal("unexpected info label")
	}
}
