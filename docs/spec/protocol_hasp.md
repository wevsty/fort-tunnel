# Handshake Authentication Stream Protocol (HASP) 握手身份验证流协议

# 设计目标
HASP 的设计目标是针对不存在可靠时钟情况下依然可以使用的认证协议。
注意：HASP 仅提供认证功能，不提供数据加密功能，传输数据的加密依赖于后端服务自行实现。

## 协议数据定义

`USER_NAME`,`USER_INPUT_SECRET`,`hash_algorithm` 语义、要求同 ASP 协议一致，参考文档 protocol_asp.md

```text
MAIN_SECRET = HMAC(
    hash_algorithm,
    key = USER_INPUT_SECRET,
    msg = "USER_SECRET_DATA" || "-" || USER_NAME
)
```

`PROTOCOL_TAG` = "HASP-v2"

`HANDSHAKE_HELLO`：
```text
CLIENT_RANDOM_SALT  64 bytes
USER_ID              8 bytes uint64 big-endian , 后续简写 USER_ID(8, be)
CLIENT_HELLO_HMAC   32 bytes
USER_ID = uint64(
    truncate_first_8_bytes(
        HMAC(
            hash_algorithm,
            key = MAIN_SECRET,
            msg = "ALLOWED_USER_NAME" || "-" || USER_NAME
        )
    )
)
CLIENT_HELLO_MESSAGE = CLIENT_RANDOM_SALT || USER_ID(8, be) || PROTOCOL_TAG || "-" || "CLIENT-HELLO"
CLIENT_HELLO_HMAC = truncate_first_32_bytes(
    HMAC(hash_algorithm, key = MAIN_SECRET, msg = CLIENT_HELLO_MESSAGE)
)
```

`HANDSHAKE_CHALLENGE`：
```text
SERVER_RANDOM_SALT      64 bytes 
SERVER_CHALLENGE_HMAC   32 bytes

SHARED_SALT = CLIENT_RANDOM_SALT || SERVER_RANDOM_SALT || USER_ID(8, be)
SERVER_CHALLENGE_MESSAGE = SHARED_SALT || PROTOCOL_TAG || "-" || "SERVER-CHALLENGE"
SERVER_CHALLENGE_HMAC = truncate_first_32_bytes(
    HMAC(hash_algorithm, key = MAIN_SECRET, msg = SERVER_CHALLENGE_MESSAGE)
)
```

`HANDSHAKE_RESPONSE`：

```text
CLIENT_RESPONSE_HMAC  32 bytes

CLIENT_RESPONSE_MESSAGE = SHARED_SALT || PROTOCOL_TAG || "-" || "CLIENT-RESPONSE"
CLIENT_RESPONSE_HMAC = truncate_first_32_bytes(
    HMAC(hash_algorithm, key = MAIN_SECRET, msg = CLIENT_RESPONSE_MESSAGE)
)
```
## 程序前期准备工作

- 哈希算法应由程序启动时的配置决定，一旦启动完毕无法进行更改。
- 服务端启动时为每个用户计算 `MAIN_SECRET` 和 `USER_ID`，建立 `USER_ID -> 用户` 映射。
   如果 `USER_NAME` 重复或 `USER_ID` 冲突，服务端必须拒绝启动。

## 协议流程

1. 客户端使用 CSPRNG 生成随机 64 字节 CLIENT_RANDOM_SALT ，按上述公式计算 `USER_ID` 和 `CLIENT_HELLO_HMAC` 向服务器发送 104 字节 `HANDSHAKE_HELLO`。
2. 服务端收到完整的 104 字节后：
   - 按 `USER_ID` 查表；查找失败按认证失败处理。
   - 根据持有的信息按照公式计算 `CLIENT_HELLO_HMAC` 并用常数时间比较函数与客户端发送的 `CLIENT_HELLO_HMAC` 进行比较，不匹配则按认证失败处理。
   - 使用 CSPRNG 生成 `SERVER_RANDOM_SALT` 并向客户端发送 96 字节的 `HANDSHAKE_CHALLENGE`。
3. 客户端收到完整的 96 字节 `HANDSHAKE_CHALLENGE` 后：
   - 根据持有的信息按照公式计算并验证 `SERVER_CHALLENGE_HMAC`，不匹配则按认证失败处理。
4. 客户端生成 `RESPONSE_MESSAGE` 并计算 `CLIENT_RESPONSE_HMAC` 最后向服务器发送 32 字节的 `HANDSHAKE_RESPONSE`
5. 客户端发送完认证信息后，直接开始转发收到的数据。
6. 服务端验证 `CLIENT_RESPONSE_HMAC` 后结束握手流程。
   `HANDSHAKE_RESPONSE` 帧后紧随的字节属于应用数据，必须保留并转发给下一级，不得丢弃；
   如验证成功则与指定后端建立连接开始转发数据。
   如验证失败则按认证失败处理。

`HANDSHAKE_TOTAL_TIMEOUT` 默认为 5 秒，可配置；服务端从连接建立开始计时，全部认证步骤应在该时间内完成。
`HANDSHAKE_STEP_TIMEOUT` 默认为 3 秒，可配置；任意单一握手步骤都应该在该时间内完成。

## 注意事项
- 客户端在发送 `HANDSHAKE_RESPONSE` 后可以乐观发送应用数据，服务端必须等 `CLIENT_RESPONSE_HMAC` 校验通过才可与后端建立连接并转发，认证完成前不得连接后端。
- 遇到未知 `USER_ID` 、任意 HMAC 认证失败、认证超时等情况时应表现一致，直接关闭连接。
- `USER_ID` 查表未命中时执行一次 dummy HMAC 计算，确保抹平耗时差异后再关闭连接。
- 服务端只读取恰好 104 字节作为 `HANDSHAKE_HELLO`、恰好 32 字节作为 `HANDSHAKE_RESPONSE`；帧后紧随的字节属于应用数据，必须保留并转发，不得丢弃。
- 如果读取握手帧时使用 `bufio.Reader`，必须把缓冲区中剩余字节交给后续转发路径或 `tls.Server`。
- 双方随机盐都必须来自 CSPRNG，且每个连接新生成、禁止复用；每个连接只允许进行一次 challenge/response，失败即关闭连接。
- HASP 不提供加密，仅提供认证；需要机密性时应使用 HASPTLS、后端服务自身加密或透明 TLS。
- 握手帧明文暴露 `USER_ID`（稳定的伪匿名标识，可被关联）和随机盐；攻击者捕获完整握手后仍可对 `USER_INPUT_SECRET` 做离线字典攻击，建议使用高熵随机密钥，不建议使用人类口令。
- 双向认证基于同一个 `MAIN_SECRET` 的对称信任模型：持有该 secret 的任意一方都可以冒充另一方。
- 协议任何字段、标签或消息发生变化时都必须升级 `PROTOCOL_TAG`（例如 `HASP-v2` → `HASP-v3`），不得在 `HASP-v2` 内改变派生输入。
