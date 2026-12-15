# fort-tunnel

> English version: [README.md](../README.md)

fort-tunnel 是一个面向 SSH、RDP 等敏感端口的**安全访问代理**。
fort-tunnel 可以把真实服务置于认证/加密隧道之后，减少端口直接暴露带来的扫描与暴力破解风险。
fort-tunnel 也可以为非加密服务提供安全的加密隧道。

```text
客户端应用
   │
   ▼
[fort-tunnel client 模式] ── ASP / ASPTLS / HASP / HASPTLS / TLS ──▶ [fort-tunnel server 模式] ──▶ 真实服务
```

## 项目优势

- [x] 以安全为优先进行设计和开发。
- [x] 可提供前置网络流量认证，避免未认证流量探测或接触后端资源。
- [x] 可选择流量加密。
- [x] 多用户友好。
- [x] 基于 Go 的内存安全保证，内存行为可预期。
- [x] 强制代码静态检查。
- [x] 接近 100% 代码语句覆盖率。
- [x] 由 GitHub Actions 从源码自动构建发布，构建过程可追溯。

## 协议

| 协议 | 认证 | 加密 | 说明 |
| --- | --- | --- | --- |
| `tcp` | 无 | 无 | 纯TCP转发 |
| `asp` | 有 | 无 | 仅进行用户验证，适合后端协议本身已有加密的场景，例如 SSH |
| `asptls` | 有 | TLS 1.3 | 兼顾用户验证和数据加密需求 |
| `hasp` | 有 | 无 | 不依赖可靠时钟的 HASP 握手认证，仅进行用户验证 |
| `hasptls` | 有 | TLS 1.3 | 不依赖可靠时钟的 HASP 认证与数据加密 |
| `tls` | 无 | TLS 1.3 | 透明 TLS，可为不支持TLS的服务附加TLS |

## 工作模式

### 服务端

服务端监听公网或受限网络地址，完成认证/解密后把连接转发到真实后端：

```text
公网客户端 → fort-tunnel（server 模式）→ 127.0.0.1:22
```

### 客户端

客户端在本地监听一个端口，把本地应用的连接通过 ASP/ASPTLS 送到服务端：

```text
本地应用 → fort-tunnel（client 模式）→ fort-tunnel（server 模式）→ 真实服务
```

## 构建

需要 Go 1.27.5 或更高兼容版本。

```bash
go build ./...
go test ./...
```

### 代码测试覆盖率

```bash
$ go test ./... -cover
        fort-tunnel                       coverage: 0.0% of statements
ok      fort-tunnel/cmd                   coverage: 100.0% of statements
ok      fort-tunnel/internal/access       coverage: 100.0% of statements
ok      fort-tunnel/internal/asp          coverage: 100.0% of statements
ok      fort-tunnel/internal/asptls       coverage: 100.0% of statements
ok      fort-tunnel/internal/auth         coverage: 100.0% of statements
ok      fort-tunnel/internal/config       coverage: 100.0% of statements
ok      fort-tunnel/internal/hashspec     coverage: 100.0% of statements
ok      fort-tunnel/internal/hasp         coverage: 100.0% of statements
ok      fort-tunnel/internal/hasptls      coverage: 100.0% of statements
ok      fort-tunnel/internal/identity     coverage: 100.0% of statements
ok      fort-tunnel/internal/limit        coverage: 100.0% of statements
ok      fort-tunnel/internal/logging      coverage: 100.0% of statements
ok      fort-tunnel/internal/netutil      coverage: 100.0% of statements
ok      fort-tunnel/internal/proxy        coverage: 100.0% of statements
ok      fort-tunnel/internal/tlsidentity  coverage: 100.0% of statements
ok      fort-tunnel/internal/tlsproxy     coverage: 100.0% of statements
ok      fort-tunnel/internal/tlsupgrade   coverage: 100.0% of statements
ok      fort-tunnel/internal/ttlcache     coverage: 100.0% of statements
ok      fort-tunnel/internal/tunnel       coverage: 100.0% of statements
ok      fort-tunnel/internal/version      coverage: 100.0% of statements
```

## 快速开始

1. 复制并修改示例配置：

```bash
cp example/server.yaml /etc/fort-tunnel/server.yaml
cp example/client.yaml /etc/fort-tunnel/client.yaml
```

2. 把两份配置中的 `RAND_SECRET` 替换为至少 32 字节的高熵预共享密钥（例如 `fort-tunnel rand --base64 32` 的输出），
   并确保两端使用相同的 `USER_NAME`、密钥和 `hash_algorithm`。

3. 启动服务端/客户端：

```bash
fort-tunnel run --config "/etc/fort-tunnel/server.yaml"
fort-tunnel run --config "/etc/fort-tunnel/client.yaml"
```

## 配置

完整且逐项注释的示例见：

- [`example/server.yaml`](../example/server.yaml)
- [`example/client.yaml`](../example/client.yaml)

### 生成随机密钥

`fort-tunnel rand` 使用 `crypto/rand` 生成随机字节，适合直接作为 `USER_INPUT_SECRET`：

```bash
# 默认 32 字节，输出标准 base64
fort-tunnel rand

# 显式指定长度和编码
fort-tunnel rand --base64 32
fort-tunnel rand 32 --hex
```

默认长度为 32 字节，默认输出 base64；`--hex` 切换为十六进制；长度小于 32 字节时会向 stderr 输出警告。

### 自签证书

透明 TLS 模式下客户端默认同时校验证书链和主机名。
自签证书如果没有与 `connect` 主机名或 `tls.server_name` 匹配的 SAN，握手会失败。

可选处理方式：
- 重新签发带正确 SAN 的证书，并设置 `tls.server_name`（推荐）。
- 只配置 `tls.cert_hash`：使用仅指纹校验，不校验主机名和系统根；证书轮换时需要同步更新配置。
- 配置 `tls.ca_file` 并设置 `tls.skip_server_name_verify: true`：仍然校验证书链，但跳过主机名校验；启动时输出 WARN。

### 如何获得 `tls.cert_hash`

`cert_hash` 是服务端**证书 DER** 的 SHA-256 指纹，不是 PEM 文件本身的哈希。

```bash
# 直接输出带冒号的指纹，复制 "=" 后面的值即可
openssl x509 -in server.crt -noout -fingerprint -sha256

# 或输出不带冒号的小写十六进制
openssl x509 -in server.crt -outform DER | sha256sum

# 如果证书文件是 DER 格式
openssl x509 -inform DER -in server.crt -noout -fingerprint -sha256
```

以下两种写法都可以直接填入 `cert_hash`：

```yaml
cert_hash: "AB:CD:EF:..."
cert_hash: "sha256:abcdef..."
```

## fail2ban 支持
可解析的关键日志：

```text
[WARN] asp authentication failure: event=auth_failure remote_ip=192.0.1.10 protocol=asp reason=bad_hmac
[WARN] hasp authentication failure: event=auth_failure remote_ip=192.0.1.11 protocol=hasp reason=bad_hmac
[WARN] tls handshake failure: event=tls_handshake_failure remote_ip=2001:db8::1 protocol=asptls reason=handshake_failed
[WARN] ip blocked: event=ip_blocked remote_ip=192.0.1.10 prefix=192.0.1.10/32 duration=5m0s reason=asp_authentication_failure
```

示例 filter：

```ini
[Definition]
failregex = ^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \[WARN\] asp authentication failure: .*remote_ip=<HOST>.*$
            ^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \[WARN\] hasp authentication failure: .*remote_ip=<HOST>.*$
            ^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \[WARN\] tls handshake failure: .*remote_ip=<HOST>.*$
ignoreregex =
```

## 文档

- [`docs/spec/protocol_asp.md`](spec/protocol_asp.md)：ASP 协议
- [`docs/spec/protocol_asp_tls.md`](spec/protocol_asp_tls.md)：ASPTLS 协议
- [`docs/spec/protocol_hasp.md`](spec/protocol_hasp.md)：HASP 协议
- [`docs/spec/protocol_hasp_tls.md`](spec/protocol_hasp_tls.md)：HASPTLS 协议

## License

[MIT](../LICENSE)
