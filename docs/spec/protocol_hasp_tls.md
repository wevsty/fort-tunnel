# Handshake Authentication Stream Protocol over TLS (HASPTLS)

HASP 协议的有关部分参考 `protocol_hasp.md`
参考 ASPTLS 协议实现，HASP 认证完成后立刻开始执行 TLS 握手，转换为标准的 TLS 连接。

## 设计说明
参考 ASPTLS 协议，结合 HASP 协议的认证功能和 TLS 的加密功能，为后端服务提供完整的保护。

HASPTLS 设计：
1. 建立连接使用 HASP 认证。
2. 完成 HASP 认证后立刻进行 TLS 握手升级为标准 TLS 连接。

- 证书的部分双方采用统一模板由 `MAIN_SECRET` 派生生成，这样就保证了双方只有一个共享密钥的前提下能得到相同的证书，从而进行标准的 TLS 连接。

## 实现方式

HASPTLS 与 ASPTLS 不同之处在于：
1. 认证部分由 ASP 更改为 HASP。
2. TLS 证书派生时 PROTOCOL_TAG = "HASPTLS-v3"
3. 证书派生 INFO 使用 USER_NAME 而不是 USER_ID

其他参数细节和实现方式与 ASPTLS 完全相同，请参阅 ASPTLS 文档。

## 注意事项
- HASP 握手本身仍使用 "HASP-v3" TAG，只有 TLS 证书派生使用 "HASPTLS-v3" TAG。
- HASPTLS 在 HASP 失败时不进入 TLS 握手，服务端在 HASP 认证完成后才按 USER_NAME 选择证书。
- 证书派生方法虽然与 ASPTLS 完全相同，但由于 PROTOCOL_TAG 不一致，最终生成的证书并不一致。
- 如协议需要进行任何改变，请注意升级协议标签(PROTOCOL_TAG)（比如 "HASPTLS-v2" -> "HASPTLS-v3"）。

## 证书派生

```text
PROTOCOL_TAG = "HASPTLS-v3"
IKM          = MAIN_SECRET
SALT         = PROTOCOL_TAG || "-" || "salt"
INFO         = PROTOCOL_TAG || "-" || "info" || "-" || USER_NAME
LEN          = 32 bytes (ed25519.SeedSize)

IDENTITY_KEY = HKDF(hash = hash_algorithm, IKM, SALT, INFO, LEN)
SEED = IDENTITY_KEY[0:32]
```

- `MAIN_SECRET`, `USER_NAME`, `hash_algorithm` 有关信息参考 ASP/HASP 协议文档。
- `USER_NAME` 请注意应为utf-8编码，长度不得为0，长度不得超过255。
