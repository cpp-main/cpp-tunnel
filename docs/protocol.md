# cpp-tunnel 协议

本文描述 cpp-tunnel client 与 server 之间的二进制协议。协议目标是：在不改变 SOCKS5 字节流的前提下，为 client 到 server 的 TCP 连接提供双向认证与对称加密。

## 1. 传输模型

- 传输层：TCP。
- 一条本地 TCP 连接对应一条 tunnel TCP 连接，再对应一条到 `cpp-socks5` 的 TCP 连接。
- tunnel 只转发字节流，不解析 SOCKS5。SOCKS5 握手、用户名/密码认证、CONNECT 请求均由服务器上的 `cpp-socks5` 处理。
- 数据方向：
  - `c2s`：client → server。
  - `s2c`：server → client。

## 2. 版本与密钥

协议有两个版本：

| 版本 | 用途 | ClientHello |
|---:|---|---|
| 1 | 旧版共享 PSK | 22 字节，无 client_id |
| 2 | 每 client 独立 PSK | `24 + id_len` 字节，含 flags 与 client_id |

client 配置了 `client_id` 时使用 v2，否则使用 v1。服务端可同时启用两者：`key` 非空时接受 v1；`clients` 非空时接受 v2。

```text
master_key     = SHA-256("cpp-tunnel v1 master key" || passphrase)
handshake_key  = HMAC-SHA256(master_key, "cpp-tunnel handshake key")      // v1
handshake_key  = HMAC-SHA256(master_key, "cpp-tunnel v2 handshake key")   // v2
```

`||` 表示字节串拼接。字符串标签不包含结尾 `\0`。`passphrase` 来自 `key` 或 `key_file`；v2 时使用服务端 `clients` 中同 `id` 条目的密钥。

> PSK 较弱时，攻击者可以离线字典攻击握手信息。请使用随机密钥，或使用 `key_file` 保存 `openssl rand -base64 32` 生成的内容。

## 3. 握手

所有版本共享：

```text
magic[4] = "CPTN"
type     = 1: ClientHello, 2: ServerHello, 3: ClientFinished
```

v1 的版本号为 `0x01`，v2 为 `0x02`。当前握手包中没有多字节整数；client_id 长度为 1..64 字节，只允许可打印字符（不含控制字符）。

### 3.1 ClientHello

v1（22 字节）：

| 字段 | 长度 | 说明 |
|---|---:|---|
| magic | 4 | `CPTN` |
| version | 1 | `0x01` |
| type | 1 | `0x01` |
| client_nonce | 16 | 客户端安全随机数 |

v2（`24 + id_len` 字节）：

| 字段 | 长度 | 说明 |
|---|---:|---|
| magic | 4 | `CPTN` |
| version | 1 | `0x02` |
| type | 1 | `0x01` |
| flags | 1 | bit0=control，bit1=presence；其它位必须为 0，两位不能同时置位 |
| id_len | 1 | `1..64` |
| client_nonce | 16 | 客户端安全随机数 |
| client_id | id_len | 客户端标识，明文 |

`flags`：

- `0x00`：普通数据会话。
- `0x01`：旧版 control 会话。当前 client 已不再使用；server 保留兼容，会下发监听地址配置后关闭连接。
- `0x02`：presence 在线会话。client 启动即建立，server 认证后不连接 target、不接收业务 Data，只保持连接用于在线状态展示；client 每 10 秒发送加密 Ping，断线后每 3 秒重连。

服务端先读取 version、flags 与 id_len，再按 id 查找密钥：

- v1：使用服务端 `key`；`key` 为空则拒绝。
- v2：在 `clients` 中查找 `id`；找不到则拒绝。
- 找到密钥后，用该密钥与 flags 初始化握手，并验证 ClientHello 中的 flags/client_id 与查找结果一致。

### 3.2 ServerHello（54 字节）

v1 与 v2 长度相同，仅 version 不同：

| 字段 | 长度 | 说明 |
|---|---:|---|
| magic | 4 | `CPTN` |
| version | 1 | `0x01` 或 `0x02` |
| type | 1 | `0x02` |
| server_nonce | 16 | 服务端安全随机数 |
| server_proof | 32 | 见下 |

```text
// v1
server_proof = HMAC-SHA256(handshake_key,
                           "cpp-tunnel server proof" ||
                           client_nonce || server_nonce)

// v2
server_proof = HMAC-SHA256(handshake_key,
                           "cpp-tunnel v2 server proof" ||
                           flags || id_len || client_id ||
                           client_nonce || server_nonce)
```

client 必须使用常量时间比较验证 `server_proof`。验证失败时关闭连接，绝不发送加密数据。

### 3.3 ClientFinished（38 字节）

| 字段 | 长度 | 说明 |
|---|---:|---|
| magic | 4 | `CPTN` |
| version | 1 | `0x01` 或 `0x02` |
| type | 1 | `0x03` |
| client_proof | 32 | 见下 |

```text
// v1
client_proof = HMAC-SHA256(handshake_key,
                           "cpp-tunnel client proof" ||
                           client_nonce || server_nonce)

// v2
client_proof = HMAC-SHA256(handshake_key,
                           "cpp-tunnel v2 client proof" ||
                           flags || id_len || client_id ||
                           client_nonce || server_nonce)
```

server 验证通过后才连接 `cpp-socks5`。双方由此完成相互认证，并抵抗重放：server 每次生成新的随机 `server_nonce`，旧握手无法复用。client_id 作为握手 transcript 的一部分，不能在不改变 proof 的情况下被替换。

## 4. 会话密钥

握手双方验证完成后，使用 HKDF-SHA256 从该 client 的 `master_key` 派生两个方向各自的 32 字节密钥和 12 字节 nonce 前缀：

```text
salt = client_nonce || server_nonce

// v1
c2s_out = HKDF-SHA256(ikm=master_key, salt=salt, info="cpp-tunnel c2s", L=44)
s2c_out = HKDF-SHA256(ikm=master_key, salt=salt, info="cpp-tunnel s2c", L=44)

// v2
c2s_out = HKDF-SHA256(ikm=master_key, salt=salt, info="cpp-tunnel v2 c2s", L=44)
s2c_out = HKDF-SHA256(ikm=master_key, salt=salt, info="cpp-tunnel v2 s2c", L=44)

c2s_key          = c2s_out[0..31]
c2s_nonce_prefix = c2s_out[32..43]
s2c_key          = s2c_out[0..31]
s2c_nonce_prefix = s2c_out[32..43]
```

两个方向的密钥相互独立。不同 client 的 `master_key` 不同，因此即使 server_nonce 相同也不会得到相同会话密钥。

## 5. 加密记录

加密算法：ChaCha20-Poly1305（RFC 8439），认证标签 16 字节。

```text
record_plain[0]     = type            (1 字节)
record_plain[1..]   = payload         (0..65535 字节)

cipher_size = 1 + payload_size + 16
wire        = cipher_size:uint32_be || ciphertext(cipher_size)
```

- 客户端到服务端只使用 `c2s_key` 加密；服务端到客户端只使用 `s2c_key` 加密。
- 每个方向维护独立的 64 位序列号，从 0 开始，每成功加密/解密一条记录加 1。
- 12 字节 nonce = `nonce_prefix`，随后把最后 8 字节按大端与序列号异或。
- AEAD AAD 为 12 字节：`cipher_size:uint32_be || sequence:uint64_be`。
- 接收端必须校验 `cipher_size` 范围：`17 <= cipher_size <= 65552`，并在密文完整到达后再解密。
- 任意认证失败、长度非法或序列号耗尽都视为致命错误，关闭双方连接。

记录类型：

| 值 | 名称 | 说明 |
|---:|---|---|
| `0x01` | Data | 透传业务字节；UDP 会话中一条记录承载一个数据报 |
| `0x02` | Close | 对端正常关闭；payload 为空 |
| `0x03` | Config | 旧版 control 会话的监听配置（当前 client 不使用） |
| `0x04` | Connect | 数据会话的建连请求，携带 channel/proto/remote |
| `0x05` | Ping | presence 心跳；payload 为空 |
| `0x06` | Pong | 预留心跳响应 |
| `0x07` | ReverseRegister | client 向 server 注册反向监听 |
| `0x08` | ReverseOpen | server 通知 client 建立反向数据隧道 |
| `0x09` | ReverseBindResult | server 返回反向监听绑定结果 |

### 5.1 Connect 记录

数据会话在握手完成后、发送业务 Data 之前，必须先发送一条 Connect 记录：

```text
version     : uint8  = 3（新客户端；1/2 为旧格式）
proto_len   : uint8
proto       : proto_len 字节，目前为 "tcp" 或 "udp"
name_len    : uint8
name        : name_len 字节，通道名
host_len    : uint8
host        : host_len 字节
port        : uint16_be
source_len  : uint8
source      : source_len 字节，正向下行客户端地址
direction   : uint8  = 0 正向 / 1 反向
reverse_id  : uint32_be
```

`source` 例如 `127.0.0.1:54321`，仅用于 Web 展示；旧版格式没有该字段，server 显示 `-`。

`direction=0` 时 server 校验后按 `proto` 处理：

- `tcp`：连接 `host:port`，后续 Data 记录是双向 TCP 字节流。
- `udp`：建立连接到 `host:port` 的 UDP socket；后续每条 Data 记录是一个独立 UDP 数据报，server 收到的 UDP 回复也逐条封装成 Data 记录返回。

`direction=1` 为反向数据隧道：`reverse_id` 必须对应 server 已为该 client 创建并挂起的反向用户连接/UDP 源；server 不使用 `host:port` 主动连接，而是把它作为 client 本地目标展示信息。`channel`、`proto`、`client_id` 必须与挂起项一致。

### 5.2 反向控制记录

仅在 presence 连接上使用：

- `ReverseRegister`：`version=1 || channel_len || channel || proto_len || proto || host_len || bind_host || bind_port:uint16_be`。client 让 server 绑定 `bind_host:bind_port`。
- `ReverseBindResult`：`version=1 || channel_len || channel || success:uint8 || error_len || error`。
- `ReverseOpen`：`version=1 || reverse_id:uint32_be || channel_len || channel`。server 通知 client 为该 ID 建立反向数据隧道。

`remote` 完全由已认证的 client 指定。server 会按自己的网络权限连接该地址，因此服务器管理员必须信任所有持有有效 PSK 的 client；否则存在被用作内网转发/SSRF 跳板的风险。

为兼容旧版 client，server 在未收到 Connect 而先收到 Data 时，会回退到服务端配置的 `target`（TCP）。

### 5.3 Config 记录（旧版兼容）

仅旧版 control 会话使用。payload：

```text
config_version : uint8  = 1
count          : uint8  = 1..16
repeat count:
    host_len   : uint8  = 1..255
    host       : host_len 字节
    port       : uint16_be
```

当前 client 已改为从本地 `channels` 配置监听地址，不再请求 Config 记录；server 保留解析代码用于兼容旧版本。

## 6. 连接关闭

- TCP Data 记录可按任意边界切分，单条 payload 最大 65535 字节。
- UDP Data 记录必须一条对应一个数据报，单个数据报最大 65507 字节。
- 本地 TCP 连接 EOF 或 UDP 流空闲超时后，发送 Close 并关闭 tunnel。
- UDP 客户端按本地源地址维护独立 tunnel；空闲 60 秒回收，下一次数据报重新建连。
- 收到 Close 记录时关闭对应的本地/上游连接。
- 没有实现 TCP half-close。

## 7. 超时

- 握手、连接 tunnel server、DNS 解析使用配置项 `timeout`，默认 10 秒。
- 关闭时的发送队列排空最多等待 1 秒，避免异常对端导致会话悬挂。
- UDP 流空闲 60 秒后关闭。
- presence 连接由心跳保活：client 每 10 秒发送 Ping，server 30 秒未收到任何合法记录即判定离线；断线后 client 每 3 秒重连。
- TCP 加密记录阶段不设置固定空闲超时，以免误断长时间保持的 HTTP 连接。

## 8. 安全属性与边界

已提供：

- 双向 PSK 认证，防止未授权 client 使用服务器，防止 client 连接伪造服务器。
- v2 每 client 独立 PSK：撤销或替换一个 ID 的密钥不影响其他 client。
- 抗被动监听：SOCKS5 与业务数据均在 AEAD 记录内。
- 抗篡改：每条记录都经过 Poly1305 认证，长度头也作为 AAD 被认证。
- 抗重放：每次握手使用双方随机 nonce；每个记录使用唯一序列号派生 nonce。
- v2 的 client_id 被纳入 proof transcript，不能在握手后被替换。
- 所有 Data/Connect 记录都受 AEAD 保护；server 只接受已认证 client 的 Connect 目标。

未提供：

- `client_id` 保密性。它明文传输，仅作为密钥选择标识，不应包含密码等敏感信息。
- 防 ID 枚举。未知 client_id 会直接断开；若 ID 本身敏感，需要额外设计。
- 对 client 指定 remote 目标的网络访问控制。已认证 client 可以让 server 连接其可达的任意 TCP/UDP 地址；反向通道还会让 server 用户访问 client 内网可达服务。请只向可信 client 发放密钥，并配合服务器与 client 侧防火墙/网络策略。
- 前向保密（PSK 泄漏后，历史密文可能被解密）。若要前向保密，需要在握手中加入临时 DH/ECDH。
- 流量填充。记录长度和连接时间仍可被观察。
- 抗主动阻断/流量伪装。协议不是 TLS，无法对抗基于流量特征的主动审查。
- 多路复用。每条浏览器 TCP 连接独立握手，连接数较多时握手开销会增加。