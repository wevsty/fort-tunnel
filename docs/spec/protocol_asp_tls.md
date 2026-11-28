# Authentication Stream Protocol over TLS (ASPTLS)

参考 ASP 协议实现，ASP 认证完成后立刻开始执行 TLS 握手，转换为标准的 TLS 连接。
ASP 协议的部分参考 `protocol_asp.md`。
TLS 证书由每个用户的 `MAIN_SECRET` 派生，而非固定证书。

## 1. 设计目标

ASP 协议解决了用户认证的问题，但如果后端服务不支持 TLS 等加密协议，那么数据不得不明文传输，这是一个重大的安全风险。
所以文档设计 ASPTLS 协议，结合 ASP 协议的认证功能和 TLS 的加密功能，为后端服务提供完整的保护。
标准的 TLS 始终需要生成证书，解决证书验证问题，相对来说实际配置起来过于麻烦；希望在通信双方能预置一个共享密钥的情况下就可以完成 TLS 通信。

标准的解决方案是 PSK-TLS，但 Go 的标准库目前并不支持新连接直接使用 PSK-TLS，所以这里需要自己创建一个解决方案。

ASPTLS 的设计本身很简单：认证部分和 ASP 协议完全一样，随后紧跟标准的 TLS 握手升级为标准 TLS。证书的部分双方采用统一模板由 `MAIN_SECRET` 派生生成，这样就保证了双方只有一个共享密钥的前提下能得到相同的证书，从而进行标准的 TLS 连接。

## 2. 常量与标签表

```go
// 域分离标签，参与密钥派生与 MAC 输入；任何改动等于全量换发凭证
const (
    LabelTLSIdentitySalt = "ASPTLS-v1-salt"
    LabelTLSIdentityInfo = "ASPTLS-v1-info"
)

// X.509 有效期与主体字段为协议常量，不是运维参数
// notBefore 必须固定：若由运行时时钟推导，每次重启都会生成不同 DER
// notAfter 取 RFC 5280 约定的"无后效期"值，因此"证书过期"不构成故障模式
const (
    IdentityNotBefore  = "2026-01-01T00:00:00Z"
    IdentityNotAfter   = "9999-12-31T23:59:59Z"
    IdentityCommonName = "tunnel-identity"
    IdentityServerName = "tunnel.local"
)

// 证书序列号为协议常量而非派生值：它在本设计中不携带信息
// 不能取 0，x509.CreateCertificate 要求正整数序列号
const IdentitySerialNumber = 1
```

**日期跨 UTCTime(2024) 与 GeneralizedTime(9999) 编码边界混用**是 RFC 5280 §4.1.2.5 允许的标准形态。风险仅在于两端常量不一致。

## 3. TLS 证书派生

```text
IKM   = MAIN_SECRET
salt  = "ASPTLS-v1-salt"
info  = "ASPTLS-v1-info" || USER_ID(8, BE)

stream_key   = HKDF(hash = hash_algorithm, IKM, salt, info)
ed25519_seed = stream_key[0:32]
```

- `MAIN_SECRET` 由 `USER_INPUT_SECRET` 按 ASP 的公式派生；客户端和服务端必须使用相同的 `USER_NAME`、`USER_INPUT_SECRET` 和 `hash_algorithm`。
- v1 的 `info` 不包含 rotation epoch；如需轮换，必须升级协议标签（例如 `ASPTLS-v2-*`），不得在 v1 内改变派生输入。
- HKDF 输出只取前 32 字节作为 Ed25519 seed。

### 3.1 TLS 证书派生参考代码

```go
// HashSpec 由 ASP 的 hash_algorithm 配置构造
type HashSpec struct {
    Name string
    New  func() hash.Hash
    Size int
}

// identityTemplate 的每一处字段都影响 DER，因此全部取自协议常量
// rand.Reader 参数在提供了 SerialNumber 时不会被使用，保留仅为满足函数签名
func identityTemplate() *x509.Certificate {
    return &x509.Certificate{
        Subject:               pkix.Name{CommonName: IdentityCommonName},
        Issuer:                pkix.Name{CommonName: IdentityCommonName},
        DNSNames:              []string{IdentityServerName},
        SerialNumber:          big.NewInt(IdentitySerialNumber),
        NotBefore:             mustParseRFC3339(IdentityNotBefore),
        NotAfter:              mustParseRFC3339(IdentityNotAfter),
        BasicConstraintsValid: true,
        IsCA:                  true,
        KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
        ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
    }
}

// BuildIdentity 从每个用户的 MAIN_SECRET 确定性派生密钥对与自签证书
// 两端各自独立计算得到逐字节相同的 DER，因此配置中不出现证书、私钥文件或任何 hash
func BuildIdentity(spec HashSpec, mainSecret []byte, userID uint64) (*tls.Certificate, *x509.CertPool, []byte, error) {
    info := make([]byte, 0, len(LabelTLSIdentityInfo)+8)
    info = append(info, LabelTLSIdentityInfo...)
    info = binary.BigEndian.AppendUint64(info, userID)

    // 直接派生 32 字节作为 ed25519 seed；序列号取自常量，因此这里不消耗额外的流字节
    seed, err := hkdf.Key(spec.New, mainSecret, []byte(LabelTLSIdentitySalt), string(info), ed25519.SeedSize)
    if err != nil {
        return nil, nil, nil, fmt.Errorf("%w: hkdf: %w", ErrDeriveIdentity, err)
    }

    // ed25519 按 RFC 8032 确定性签名；整个派生过程不消耗任何随机源
    // 这是"两端可复现同一 DER"的前提，也是本方案不引入随机数的唯一原因
    priv := ed25519.NewKeyFromSeed(seed)

    template := identityTemplate()
    der, err := x509.CreateCertificate(rand.Reader, template, template, priv.Public(), priv)
    if err != nil {
        return nil, nil, nil, fmt.Errorf("%w: create: %w", ErrDeriveIdentity, err)
    }

    // 预先解析为 Leaf，把解析成本与失败点移到启动期，而不是留在握手路径上
    leaf, err := x509.ParseCertificate(der)
    if err != nil {
        return nil, nil, nil, fmt.Errorf("%w: parse: %w", ErrDeriveIdentity, err)
    }
    cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}

    pool := x509.NewCertPool()
    // AddCert 没有返回值；模板字段错误会在 CreateCertificate/ParseCertificate 阶段暴露
    pool.AddCert(leaf)

    return cert, pool, leaf.RawSubjectPublicKeyInfo, nil
}
```

## 4. TLS 配置

```go
// MinVersion == MaxVersion 使 TLS 1.2 的整片代码路径（renegotiation / CBC padding /
// CCS injection / 版本降级）根本不进入执行
const tlsVersion = tls.VersionTLS13

func newClientTLSConfig(cert *tls.Certificate, pool *x509.CertPool) *tls.Config {
    return &tls.Config{
        MinVersion:   tlsVersion,
        MaxVersion:   tlsVersion,
        ServerName:   IdentityServerName,
        RootCAs:      pool,
        Certificates: []tls.Certificate{*cert},
        // 固定使用当前最强的混合密钥交换组（P-384 + ML-KEM-1024）
        CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
        // 保持 nil 以禁用会话恢复：隧道均为长连接，resumption 收益不抵"恢复是否等价于认证"的歧义
        ClientSessionCache: nil,
    }
}

func newServerTLSConfig(cert *tls.Certificate, pool *x509.CertPool) *tls.Config {
    return &tls.Config{
        MinVersion:       tlsVersion,
        MaxVersion:       tlsVersion,
        Certificates:     []tls.Certificate{*cert},
        ClientCAs:        pool,
        ClientAuth:       tls.RequireAndVerifyClientCert,
        CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
        // 服务端也禁用会话票据，避免恢复语义与认证语义产生歧义
        SessionTicketsDisabled: true,
    }
}
```

ASPTLS 固定使用 `tls.SecP384r1MLKEM1024`，客户端与服务端必须运行支持该混合组的 Go 版本（Go 1.26+）。

## 5. 安全模型与注意事项

- ASPTLS 的双向证书由同一个 `MAIN_SECRET` 派生，客户端与服务端身份完全相同。持有该 secret 的任意一方都可以冒充另一方；这是对称信任模型的刻意取舍。
- ASP 帧在 TLS 之前明文传输，会暴露 `USER_ID` 和时间戳；`USER_ID` 是稳定伪匿名标识，可被关联。
- 攻击者拿到 ASP 帧或派生证书公钥后，可以对 `USER_INPUT_SECRET` 做离线字典攻击；必须使用高熵 PSK。
- 认证失败时直接关闭连接，不进入 TLS 握手，不返回可区分错误。
- 服务端必须先完成 ASP 认证，再按 `USER_ID` 选择证书和 `ClientCAs`，然后执行 TLS 握手。
- 读取 ASP 帧时不得丢弃或预读客户端提前发送的 ClientHello；如果使用 `bufio.Reader`，必须把缓冲区中剩余字节交给 `tls.Server`。
- 仅允许 TLS 1.3；禁用会话恢复；不得设置 `InsecureSkipVerify`。
