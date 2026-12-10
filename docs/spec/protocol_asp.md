# Authentication Stream Protocol (ASP) 身份验证流协议

Authentication Stream Protocol 这里简称 ASP，设计目标是针对已经存在加密的标准协议额外增加一个认证过程。
比如 SSH 协议本身已经包括认证和加密但由于其容易被针对性扫描并进行暴力破解，增加一个私有的认证流程有利于提高其安全性。
ASP 的设计目标是尽可能简单、减少攻击面的情况下安全地完成用户身份认证。
注意：ASP 仅提供认证功能，并不提供数据加密功能，传输数据的加密依赖于后端服务自行实现。

# ASP 协议实现

## 协议数据定义

`hash_algorithm`：默认 `BLAKE2b-256`，可配置为 `BLAKE2b-256`、`BLAKE2b-384`、`BLAKE2b-512`、`SHA-256`、`SHA-384`、`SHA-512`、`SHA3-256`、`SHA3-384`、`SHA3-512`。算法输出长度必须 >= 32 字节。

`USER_NAME`：来自用户输入/指定的用户名，UTF-8 字节序列。

`USER_INPUT_SECRET`：用户输入的预共享密钥（PSK）。按字面量使用，不解析 htpasswd 哈希前缀。

`MAIN_SECRET`：

```text
MAIN_SECRET = HMAC(
    hash_algorithm,
    key = USER_INPUT_SECRET,
    msg = "USER_SECRET_DATA" || "-" || USER_NAME
)
```

`MAIN_SECRET` 是每个用户独立的根密钥，长度等于所选哈希的输出长度。

`PUBLIC_MESSAGE`：

```text
64 bytes RANDOM_SALT
8  bytes UNIX_TIMESTAMP   big-endian uint64, 64 位 Unix 时间戳（秒）
8  bytes USER_ID          big-endian uint64
USER_ID = truncate_first_8_bytes(HMAC(hash_algorithm, key = MAIN_SECRET, msg = "ALLOWED_USER_NAME" || "-" || USER_NAME))
PUBLIC_MESSAGE = SALT || UNIX_TIMESTAMP || USER_ID
```

`AUTH_HASH`：

```text
MAC_MESSAGE = PUBLIC_MESSAGE || "ASPv1"
AUTH_HASH = truncate_first_32_bytes(HMAC(hash_algorithm, key = MAIN_SECRET, msg = MAC_MESSAGE))
```

```text
DATA_FRAME = PUBLIC_MESSAGE || AUTH_HASH
PUBLIC_MESSAGE 固定为 80 字节，AUTH_HASH 固定为 32 字节，DATA_FRAME 合计固定为 112 字节。
```

## 协议流程

1. 客户端使用 `crypto/rand` 生成新的 64 字节 `RANDOM_SALT`，读取当前 Unix 时间戳，按上述公式计算 `USER_ID`、`AUTH_HASH`，并向服务器发送 112 字节 `DATA_FRAME`。
   发送完认证信息后，客户端可以不等待服务器回复，直接开始转发收到的数据。
2. 服务端启动时为每个用户计算 `MAIN_SECRET` 和 `USER_ID`，建立 `USER_ID -> 用户` 映射。
   如果 `USER_NAME` 重复或 `USER_ID` 冲突，服务端必须拒绝启动。
3. 服务端收到完整的 112 字节后：
   - 按 `USER_ID` 查表；查不到则按认证失败处理。
   - 使用该用户的 `MAIN_SECRET` 计算 `AUTH_HASH`，并用常数时间比较。
   - 检查 `UNIX_TIMESTAMP` 与服务端时间的误差是否在正负 `ACCEPT_TIME` 秒以内。
   - 检查 `RANDOM_SALT` 是否已在重放缓存中。
4. 验证通过后进入转发流程，与后端建立连接，并把认证帧之后的数据转发给目标。
   认证成功不发送任何响应帧。
5. 验证失败时直接关闭连接，不返回错误码或可区分的错误信息。

`ACCEPT_TIME` 默认为 60 秒，可配置。
`AUTH_TIMEOUT` 默认为 5 秒，可配置；服务端从连接建立开始计时，应在该时间内读满整个 `DATA_FRAME`。

# 协议实现注意事项

- 协议默认基于 TCP，但要考虑可能附加于 TLS 等情况。
- HMAC-HASH 要求可兼容多种算法，比如 HMAC-SHA256 或者 HMAC-BLAKE2b-256 等，默认使用 HMAC-BLAKE2b-256。
- 算法应由程序启动时的配置决定，一旦启动完毕无法进行更改。
- 服务端接收首个认证字节数据时应该设立一个较短的超时等待时间，避免长时间等待非法客户端发送数据。
- 服务端只读取恰好 112 字节作为 `DATA_FRAME`；TCP 缓冲区中紧随其后的字节属于应用数据，必须保留并转发，不得丢弃。
- 读取认证帧时不得丢弃或预读应用数据；如果使用 `bufio.Reader`，必须把缓冲区中剩余字节交给后续转发路径。
- 客户端每次连接都必须生成新的 `RANDOM_SALT`，禁止跨连接复用。
- `RANDOM_SALT` 重放缓存：
  - 仅在认证成功后写入。
  - TTL 为 `2 * ACCEPT_TIME`。
  - 同一个 salt 再次出现视为重放，直接拒绝。
  - 缓存容量上限由服务端配置 `listen.replay_cache_capacity` 指定，默认 65536 条，必须大于 0。
  - 缓存容量满时自动淘汰时间最久的记录并写入新 salt，不得因缓存满拒绝正常认证。
  - “检查并写入”必须原子完成，避免并发重放绕过。
  - 缓存只保存在内存中，重启即清空。
- `USER_NAME` / `MAIN_SECRET` 列表应该可以从 YAML 配置文件中读取。
- `USER_NAME` / `MAIN_SECRET` 列表应该可以从一个列表文件读取，文件格式参考 htpasswd 生成的 `.htpasswd`，一行一个用户。
  格式：`USER_NAME:USER_INPUT_SECRET`。
  举例：

```text
admin00:REPLACE_WITH_HIGH_ENTROPY_PSK
admin01:$apr1$.M2EsRAc$2r8G8te2TrkUEpEhjxzPx/
admin02:{SHA}QL0AFWMIX8NRZTKeof9cXsvbvu8=
```

  冒号后的字符串按字面量作为 `USER_INPUT_SECRET`，不解析 `$apr1$`、`{SHA}` 等前缀；这些前缀只是字符串示例，不代表服务端会校验 htpasswd 哈希。
- 因为 ASP 帧明文传输，攻击者拿到帧后可以对 `USER_INPUT_SECRET` 做离线字典攻击；必须使用高熵随机密钥，不得使用人类口令。
- `USER_ID` 是稳定的伪匿名标识，同一 `USER_NAME` + `USER_INPUT_SECRET` 会得到相同 `USER_ID`；明文 ASP 帧会暴露该标识。
- `USER_NAME` 不可以重复，如果产生重复，启动时必须拒绝启动；`USER_ID` 冲突同样拒绝启动。
- 控制台输出日志时需要把 `USER_ID` 还原成 `USER_NAME`，所以内存中请保存映射关系。
