package asptls

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"fort-tunnel/internal/asp"
)

// TestBuildCredentialsDeterministic 检查两端独立派生得到逐字节相同的证书。
func TestBuildCredentialsDeterministic(t *testing.T) {
	spec := testSpec(t)
	identity := testIdentity(t, spec, "alice", "alice-secret")

	first, err := BuildCredentials(spec, identity)
	if err != nil {
		t.Fatalf("first BuildCredentials returned error: %v", err)
	}
	second, err := BuildCredentials(spec, identity)
	if err != nil {
		t.Fatalf("second BuildCredentials returned error: %v", err)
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
}

// TestBuildCredentialsTemplate 检查证书模板的协议固定字段。
func TestBuildCredentialsTemplate(t *testing.T) {
	spec := testSpec(t)
	identity := testIdentity(t, spec, "alice", "alice-secret")

	credentials, err := BuildCredentials(spec, identity)
	if err != nil {
		t.Fatalf("BuildCredentials returned error: %v", err)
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

// TestBuildCredentialsRejectsInvalidInput 检查空 secret 与非法哈希配置。
func TestBuildCredentialsRejectsInvalidInput(t *testing.T) {
	spec := testSpec(t)
	if _, err := BuildCredentials(spec, asp.Identity{Name: "alice"}); err == nil {
		t.Fatal("expected empty secret error")
	}
	if _, err := BuildCredentials(asp.HashSpec{}, testIdentity(t, spec, "alice", "alice-secret")); err == nil {
		t.Fatal("expected invalid hash spec error")
	}
}

// TestTLSConfigs 检查 ASPTLS 只启用 TLS 1.3 和双向认证。
func TestTLSConfigs(t *testing.T) {
	spec := testSpec(t)
	identity := testIdentity(t, spec, "alice", "alice-secret")
	credentials, err := BuildCredentials(spec, identity)
	if err != nil {
		t.Fatalf("BuildCredentials returned error: %v", err)
	}

	client := clientTLSConfig(credentials)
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

	server := serverTLSConfig(credentials)
	if server.MinVersion != tls.VersionTLS13 || server.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("server TLS versions = %x..%x", server.MinVersion, server.MaxVersion)
	}
	if server.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("server client auth = %v", server.ClientAuth)
	}
	if !server.SessionTicketsDisabled {
		t.Fatal("server session tickets must be disabled")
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
}
