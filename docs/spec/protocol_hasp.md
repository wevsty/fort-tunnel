# Handshake Authentication Stream Protocol (HASP) 握手身份验证流协议

# 设计目标
HASP 的设计目标是针对不存在可靠时钟情况下依然可以使用的认证协议。
注意：HASP 仅提供认证功能，不提供数据加密功能，传输数据的加密依赖于后端服务自行实现。

## 协议数据定义

`USER_NAME`,`USER_INPUT_SECRET`,`hash_algorithm` 语义、要求同 ASP 协议一致，参考文档 protocol_asp.md

`PROTOCOL_TAG` = "HASP-v3"

`HANDSHAKE_HELLO`：
```text
CLIENT_RANDOM_SALT   64 bytes
CLIENT_HELLO_HMAC    32 bytes
USER_NAME_LENGTH     1 byte, USER_NAME_LENGTH 取值必须为 1～255，表示 USER_NAME 的 UTF-8 字节长度。
USER_NAME            USER_NAME_LENGTH bytes, USER_NAME 采用 utf-8 编码

MAIN_SECRET = HMAC(
    hash_algorithm,
    key = USER_INPUT_SECRET,
    msg = "USER_SECRET_DATA" || "-" || USER_NAME
)

CLIENT_HELLO_MESSAGE =
    CLIENT_RANDOM_SALT
    || USER_NAME_LENGTH
    || USER_NAME
    || PROTOCOL_TAG
    || "-"
    || "CLIENT-HELLO"

CLIENT_HELLO_HMAC = truncate_first_32_bytes(
    HMAC(hash_algorithm, key = MAIN_SECRET, msg = CLIENT_HELLO_MESSAGE)
)
CLIENT_FIXED_AUTH_DATA = CLIENT_RANDOM_SALT || CLIENT_HELLO_HMAC
```

`HANDSHAKE_CHALLENGE`：
```text
SERVER_RANDOM_SALT      64 bytes 
SERVER_CHALLENGE_HMAC   32 bytes

SHARED_SALT =
    CLIENT_RANDOM_SALT
    || SERVER_RANDOM_SALT
    || USER_NAME_LENGTH
    || USER_NAME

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

## 协议流程

1. 客户端使用 CSPRNG 生成随机 64 字节 `CLIENT_RANDOM_SALT` ，按上述公式计算 `MAIN_SECRET`, `CLIENT_HELLO_HMAC` 向服务器发送 96 字节的`CLIENT_FIXED_AUTH_DATA`, 然后发送1字节的 `USER_NAME_LENGTH` 和不定长的 `USER_NAME`。
2. 服务端收取完整的 `HANDSHAKE_HELLO` 字节：
   - 先精确读取 96 字节固定部分。
   - 再精确读取 1 字节 `USER_NAME_LENGTH`。
   - 校验 `USER_NAME_LENGTH` 确保值必须为 1～255，如值为0按照认证失败处理。
   - 再精确读取 `USER_NAME_LENGTH` 字节。
   读取完成后：
   - 按 `USER_NAME` 查询 `USER_INPUT_SECRET`；按认证失败处理。
   - 计算 `MAIN_SECRET`, `CLIENT_HELLO_HMAC`
   - 用常数时间比较函数校验 `CLIENT_HELLO_HMAC`，不匹配则按认证失败处理。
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
- `USER_NAME` 按原始字节精确匹配，不做大小写转换、Unicode 归一化和空白裁剪。
- 遇到未知 `USER_NAME` 、任意 HMAC 认证失败、认证超时等情况时应表现一致，直接关闭连接。
- `USER_NAME` 查表未命中时执行一次 dummy HMAC 计算，确保抹平耗时差异后再关闭连接。
- 服务端只读取恰好 32 字节作为 HANDSHAKE_RESPONSE；帧后紧随的字节属于应用数据，必须保留并转发，不得丢弃。
- 如果读取握手帧时使用 `bufio.Reader`，必须把缓冲区中剩余字节交给后续转发路径或 `tls.Server`。
- 双方随机盐都必须来自 CSPRNG，且每个连接新生成、禁止复用；每个连接只允许进行一次 challenge/response，失败即关闭连接。
- HASP 不提供加密，仅提供认证；需要机密性时应使用 HASPTLS、后端服务自身加密或透明 TLS。
- 握手帧明文暴露 `USER_NAME` 和随机盐；攻击者捕获完整握手后仍可对 `USER_INPUT_SECRET` 做离线字典攻击，建议使用高熵随机密钥，不建议使用人类口令。
- 双向认证基于同一个 `MAIN_SECRET` 的对称信任模型：持有该 secret 的任意一方都可以冒充另一方。
- 协议任何字段、标签或消息发生变化时都必须升级 `PROTOCOL_TAG`（例如 `HASP-v3` → `HASP-v4`），不得在 `PROTOCOL_TAG` 内改变派生输入。
