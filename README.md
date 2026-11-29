# fort-tunnel

fort-tunnel 是一个面向 SSH、RDP 等敏感端口的**安全访问代理**。
它把真实服务置于认证/加密隧道之后，减少端口直接暴露带来的扫描与暴力破解风险。

```text
客户端应用
   │
   ▼
[fort-tunnel client 模式] ── ASP / ASPTLS / TLS ──▶ [fort-tunnel server 模式] ──▶ 真实服务
```

主要能力：

- `tcp` 纯 TCP 转发
- `asp` 基于 HMAC 的用户认证
- `asptls` ASP 认证 + TLS 1.3 双向认证
- 服务端透明 TLS 代理
- IPv4 / IPv6 支持
- IP 黑白名单、按 IP 限流、失败窗口与动态拉黑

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

## 协议

| 协议 | 认证 | 加密 | 说明 |
| --- | --- | --- | --- |
| `tcp` | 无 | 无 | 纯TCP转发 |
| `asp` | 有 | 无 | 仅进行用户验证，适合后端协议本身已有加密的场景，例如 SSH |
| `asptls` | 有 | TLS 1.3 | 兼顾用户验证和数据加密需求 |
| `tls` | 无 | TLS 1.3 | 透明 TLS，可为不支持TLS的服务附加TLS |

## 构建

需要 Go 1.27.4 或更高兼容版本。

```bash
go build ./...
go test ./...
```

## 快速开始

1. 复制并修改示例配置：

```bash
cp example/server.yaml /etc/fort-tunnel/server.yaml
cp example/client.yaml /etc/fort-tunnel/client.yaml
```

2. 替换两份配置中的 `REPLACE_WITH_HIGH_ENTROPY_PSK_AT_LEAST_32_BYTES`，并确保两端使用相同的
   `USER_NAME`、密钥和 `hash_algorithm`。

3. 启动服务端/客户端：

```bash
fort-tunnel run --config "/etc/fort-tunnel/server.yaml"
fort-tunnel run --config "/etc/fort-tunnel/client.yaml"
```

运行模式完全由配置文件中的 `listen.mode` 决定，`mode` 为必填项（`server` 或 `client`）。

## 配置

完整且逐项注释的示例见：

- [`example/server.yaml`](example/server.yaml)
- [`example/client.yaml`](example/client.yaml)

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

### 生成 `tls.cert_hash`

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

### 自签证书与主机名校验

透明 TLS 客户端默认同时校验证书链和主机名。Go 自 1.15 起只认 SAN、不认 CN，所以自签证书如果没有与 `connect` 主机名或 `tls.server_name` 匹配的 SAN，握手会失败。可选处理方式：

- 重新签发带正确 SAN 的证书，并设置 `tls.server_name`（推荐）。
- 只配置 `tls.cert_hash`：使用仅指纹校验，不校验主机名和系统根；证书轮换时需要同步更新配置。
- 配置 `tls.ca_file` 并设置 `tls.skip_server_name_verify: true`：仍然校验证书链，但跳过主机名校验；启动时输出 WARN。

最后一种方式适合「该 CA 只为本服务签发证书」的场景。如果 `ca_file` 是多用途 CA，跳过主机名会削弱身份校验，应改用 `cert_hash` 或补全 SAN。`skip_server_name_verify` 必须配合 `ca_file` 或 `cert_hash` 使用，且不能与 `insecure_skip_verify` 同时开启。

## 访问控制与限流

服务端支持：

- `access.whitelist`：最高优先级；命中后绕过黑名单和按 IP 限制，但仍受全局连接上限约束。
- `access.blacklist_file`：支持启动加载、周期原子重载；坏行跳过并告警。
- `limit.max_connections` / `max_pending_auth`：全局硬上限。
- `limit.max_connections_per_ip` / `max_new_connections_per_second`：按 IP 前缀聚合的并发与新建速率限制。
- `limit.dynamic_block`：认证/TLS 握手失败达到阈值后临时拉黑。
- `limit.max_tracked_ips` / `state_ttl` / `cleanup_interval`：有界状态表与周期清理；容量满时优先淘汰无活动、无失败、未拉黑的旧条目。

## fail2ban 支持
可解析的关键日志：

```text
[WARN] asp authentication failure: event=auth_failure remote_ip=192.0.1.10 protocol=asp reason=bad_mac
[WARN] tls handshake failure: event=tls_handshake_failure remote_ip=2001:db8::1 protocol=asptls reason=handshake_failed
[WARN] ip blocked: event=ip_blocked remote_ip=192.0.1.10 prefix=192.0.1.10/32 duration=5m0s reason=asp_authentication_failure
```

示例 filter：

```ini
[Definition]
failregex = ^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \[WARN\] asp authentication failure: .*remote_ip=<HOST>.*$
            ^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \[WARN\] tls handshake failure: .*remote_ip=<HOST>.*$
ignoreregex =
```

## 文档

- [`docs/spec/protocol_asp.md`](docs/spec/protocol_asp.md)：ASP 协议
- [`docs/spec/protocol_asp_tls.md`](docs/spec/protocol_asp_tls.md)：ASPTLS 协议

## License

[MIT](LICENSE)
