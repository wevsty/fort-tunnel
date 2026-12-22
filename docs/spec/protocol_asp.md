# Authentication Stream Protocol (ASP) 身份验证流协议

# 设计目标
1、针对已经存在加密的标准协议额外增加一个认证过程。
比如 SSH 协议本身已经包括认证和加密但由于其容易被针对性扫描并进行暴力破解，增加一个私有的认证流程有利于提高其安全性。
2、通过认证过程抵挡攻击者接触后方敏感服务。
比如某个服务的实现存在某个 0day RCE（Remote Code Execution）漏洞，额外的认证流程可阻挡攻击者直接接触该漏洞。
3、确保协议可以被简单可靠的实现，避免协议本身引入更多安全问题。
4、仅提供认证功能，不提供数据加密功能，传输数据的加密依赖于后端服务自行实现。

# ASP 协议

## 协议数据定义

`hash_algorithm`：
算法默认: `BLAKE2b-256`
要求支持: 
- `BLAKE2b-256`
- `BLAKE2b-384`
- `BLAKE2b-512`
- `SHA-256`
- `SHA-384`
- `SHA-512`
- `SHA3-256`
- `SHA3-384`
- `SHA3-512`
强制要求HASH算法输出长度必须 >= 32 字节。

`USER_NAME`：来自用户输入/指定的用户名，UTF-8 字节序列。

`USER_INPUT_SECRET`：用户输入的预共享密钥（PSK）。

`MAIN_SECRET`： 每个用户独立的主密钥。 

```text
MAIN_SECRET = HMAC(
    hash_algorithm,
    key = USER_INPUT_SECRET,
    msg = "USER_SECRET_DATA" || "-" || USER_NAME
)
```

`PROTOCOL_TAG` = "ASP-v2"

`AUTH_FRAME`：

```text
帧组成：
CLIENT_RANDOM_SALT 64 bytes
UNIX_TIMESTAMP      8 bytes uint64 big-endian, 64 位 Unix 时间戳（秒）, 后续简写 UNIX_TIMESTAMP(8, be)
USER_ID             8 bytes uint64 big-endian, 后续简写 USER_ID(8, be)
AUTH_HMAC          32 bytes
AUTH_FRAME 合计固定为 112 字节。

详细计算公式：
USER_ID = uint64(
    truncate_first_8_bytes(
        HMAC(
            hash_algorithm,
            key = MAIN_SECRET,
            msg = "ALLOWED_USER_NAME" || "-" || USER_NAME
        )
    )
)
HMAC_MESSAGE = CLIENT_RANDOM_SALT || UNIX_TIMESTAMP(8, be) || USER_ID(8, be) || PROTOCOL_TAG
AUTH_HMAC = truncate_first_32_bytes(
    HMAC(hash_algorithm, key = MAIN_SECRET, msg = HMAC_MESSAGE)
)
```


## 程序前期准备工作

- 哈希算法应由程序启动时的配置决定，一旦启动完毕无法进行更改。
- 服务端启动时为每个用户计算 `MAIN_SECRET` 和 `USER_ID`，建立 `USER_ID -> 用户` 映射。
   如果 `USER_NAME` 重复或 `USER_ID` 冲突，服务端必须拒绝启动。

## 协议流程

1. 客户端使用 CSPRNG 生成随机 64 字节 `CLIENT_RANDOM_SALT`，读取当前 64 位 Unix 时间戳，按上述公式计算 `USER_ID`、`AUTH_HMAC`，并向服务器发送 112 字节 `AUTH_FRAME`。
   发送完认证信息后，客户端不等待服务器回复，直接开始转发收到的数据。

2. 服务端从连接建立开始计时，需要在 `HANDSHAKE_TOTAL_TIMEOUT` 时间内收到至少 112 字节。
   收到完整的 112 字节后按照 `AUTH_FRAME` 进行解析并进行如下验证：
   - 按 `USER_ID` 查表；查找失败按认证失败处理。
   - 使用该用户的 `MAIN_SECRET` 计算 `AUTH_HMAC` 并用常数时间比较函数进行比较。
   - 检查 `UNIX_TIMESTAMP` 与服务端时间的误差是否在正负 `ALLOWED_TIME_OFFSET` 秒以内。
   - 检查 `CLIENT_RANDOM_SALT` 是否已在重放缓存中。
   验证通过后进入转发流程，与后端建立连接，并把认证帧之后的数据转发给目标。
   认证成功时不发送任何响应帧。
   验证失败时直接关闭连接，不返回错误码或可区分的错误信息。

`ALLOWED_TIME_OFFSET` 默认为 60 秒，可配置。
`HANDSHAKE_TOTAL_TIMEOUT` 默认为 5 秒，可配置；服务端从连接建立开始计时，应在该时间内读满整个 `AUTH_FRAME`。

# 协议实现注意事项

- 协议默认基于 TCP。
- 使用中应确保客户端和服务端双方的 `USER_NAME`、`USER_INPUT_SECRET`、`hash_algorithm` 配置相同，否则无法成功认证通过。
- `HANDSHAKE_TOTAL_TIMEOUT` 应为一个较短的超时等待时间，避免长时间等待非法客户端发送数据。
- 服务端只读取恰好 112 字节作为 `AUTH_FRAME`；TCP 缓冲区中紧随其后的字节属于应用数据，必须保留并转发。
- 认证过程中对 `AUTH_HMAC` 的比较需要使用常量时间比较函数来进行比较。
- `USER_ID` 查表未命中时使用 dummy secret 计算一次等价 HMAC，抹平耗时差异。
- 客户端每次连接都必须生成新的 `CLIENT_RANDOM_SALT` 禁止复用。
- `CLIENT_RANDOM_SALT` 需要放入防重放缓存：
  - 仅在认证成功后写入。
  - TTL 为 `2 * ALLOWED_TIME_OFFSET`。
  - 同一个 salt 再次出现视为重放，直接拒绝。
  - 缓存容量上限由服务端配置 `listen.replay_cache_capacity` 指定，默认 65536 条，必须大于 0。
  - 缓存容量满时自动淘汰时间最久的记录并写入新 salt，不得因缓存满拒绝正常认证。
  - “检查并写入”必须原子完成，避免并发重放绕过。
  - 缓存只保存在内存中，重启即清空。
- `USER_INPUT_SECRET` 按字面量使用，不进行其他解析。
- 因为 ASP 帧明文传输，攻击者拿到帧后可以对 `USER_INPUT_SECRET` 做离线字典攻击；为了确保安全性需要使用高熵随机密钥，不建议使用人类口令。
- `USER_ID` 是稳定的伪匿名标识；明文 ASP 帧会暴露该标识。
- `USER_NAME` / `USER_ID` 不可以重复，如果产生重复，启动时必须拒绝启动。
- 控制台输出日志时需要把 `USER_ID` 还原成 `USER_NAME`。
