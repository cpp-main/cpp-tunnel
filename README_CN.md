# cpp-tunnel

[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-c++11-red.svg)](https://en.cppreference.com/)
[![Tunnel](https://img.shields.io/badge/cpp--tbox-v1.18.0-blue.svg)](https://github.com/cpp-main/cpp-tbox)

[[English]](README.md)

## 介绍

`cpp-tunnel` 是为 [cpp-socks5](../cpp-socks5) 设计的加密通信隧道。它把用户电脑上的本地端口透明映射到服务器上的 `cpp-socks5`：

```text
浏览器 / 应用
      │  SOCKS5
      ▼
cpp-tunnel-client (用户电脑, 127.0.0.1:1080)
      │  ChaCha20-Poly1305 加密隧道
      ▼
cpp-tunnel-server (服务器, 0.0.0.0:8443)
      │  原始 SOCKS5 字节流
      ▼
cpp-socks5 (服务器本机, 127.0.0.1:1080)
      │
      ▼
目标网站
```

client 不解析 SOCKS5，只负责把本地 TCP 字节流加密后送走；server 收到后原样连接 `cpp-socks5`。因此 SOCKS5 认证、CONNECT、域名解析等行为全部保持原样。

## 功能

- Linux client、Linux server，基于 `cpp-tbox v1.18.0` 的 Module / Session 结构，风格与 cpp-socks5 一致。
- Windows client，原生 WinSock 实现，复用同一套协议与加密代码。
- 每条本地 TCP 连接对应一条独立加密隧道和一条上游 TCP 连接。
- 支持服务端为每个 client 配置独立密钥（`clients` + `client_id`，协议 v2）。
- 同一个 `client_id` 可被多台 client 同时使用；服务端按连接独立管理，不限制同 ID 并发。
- client 本地监听地址由 server 下发，支持一次下发多个地址与端口。
- 服务端提供 Web 实时监控：client_id、客户端地址、SOCKS5 目标、上下行 KB/s、累计流量。
- 兼容原有共享密钥模式（不配置 `client_id` 时使用协议 v1）。
- ChaCha20-Poly1305 AEAD，双向独立会话密钥。
- HMAC-SHA256 双向身份认证，PSK 不直接出现在网络上。
- 抗篡改、抗重放、常量时间验证认证标签。
- 支持配置 `key` 或独立的 `key_file`；服务端可配置多个 client 的独立密钥。
- 支持 IPv4 与域名形式的 tunnel server / upstream 地址。
- 不依赖 OpenSSL；Windows 只依赖系统 `ws2_32`、`bcrypt`。

协议细节见 [docs/protocol.md](docs/protocol.md)。

## 工程结构

```text
cpp-tunnel/
├── config/               client / server 配置示例
├── docs/                 协议文档
├── src/
│   ├── app_client.cpp    Linux client 入口
│   ├── app_server.cpp    Linux server 入口
│   ├── client/           cpp-tbox client Module / Session
│   ├── server/           cpp-tbox server Module / Session
│   ├── common/           SHA-256/HMAC/HKDF/ChaCha20-Poly1305、握手、记录协议
│   ├── win32/            Windows 原生 client
│   └── Makefile          Linux 构建
└── tests/
    └── crypto_test.cpp   RFC 向量与握手/记录测试
```

## 构建

### 1. 构建 cpp-tbox v1.18.0

```bash
git clone https://gitee.com/cpp-master/cpp-tbox.git
cd cpp-tbox
STAGING_DIR=$HOME/.tbox make 3rd-party modules RELEASE=1
```

`cpp-tunnel` 使用 `tbox_dns` 模块，需要 cpp-tbox v1.18.0 或更高版本。

### 2. Linux client 与 server

```bash
cd cpp-tunnel/src
make TBOX_STAGING=$HOME/.tbox
```

生成：

- `cpp-tunnel-client`
- `cpp-tunnel-server`

如果 cpp-tbox staging 在其他目录：

```bash
make TBOX_STAGING=/path/to/tbox/staging
```

### 3. Windows client

Windows client 不使用 cpp-tbox（v1.18.0 本身是 Linux 实现），而是使用 WinSock2，并复用 `src/common` 内的协议与加密实现。

MinGW-w64：

```bash
cd cpp-tunnel/src/win32
make
```

要求 `x86_64-w64-mingw32-g++` 可用。生成 `cpp-tunnel-client.exe`。

Visual Studio / MSVC：

```powershell
cmake -S src/win32 -B build-win -A x64
cmake --build build-win --config Release
```

## 配置

### 服务器

推荐把 `cpp-socks5` 只绑定在服务器本机回环地址，避免攻击者绕过隧道直接访问 1080：

```json
{
  "socks5": {
    "bind": "127.0.0.1:1080"
  }
}
```

`cpp-tunnel-server` 配置：

```json
{
  "tunnel-server": {
    "bind": "0.0.0.0:8443",
    "backlog": 20,
    "target": "127.0.0.1:1080",
    "key": "替换为共享随机长密钥，可留空",
    "key_file": "",
    "clients": [
      {
        "id": "laptop",
        "key": "laptop 独立密钥",
        "binds": ["127.0.0.1:1080", "127.0.0.1:8081"]
      },
      {
        "id": "phone",
        "key_file": "/etc/cpp-tunnel/phone.key",
        "binds": ["127.0.0.1:1080"]
      }
    ],
    "client_binds": ["127.0.0.1:1080"],
    "web_bind": "127.0.0.1:8080",
    "timeout": 10
  }
}
```

| 字段 | 说明 |
|---|---|
| `bind` | 隧道监听地址，默认 `0.0.0.0:8443` |
| `backlog` | listen backlog |
| `target` | 服务器上 `cpp-socks5` 的地址，默认 `127.0.0.1:1080` |
| `key` | 旧版 v1 共享密钥；为空表示禁用 v1 |
| `key_file` | 保存 v1 密钥的文件，自动去除首尾空白 |
| `clients` | v2 client 列表；每项含 `id`、`key`/`key_file`，可选 `binds` |
| `binds` | 该 `client_id` 的本地监听地址数组；client 会同时绑定全部地址 |
| `client_binds` | 未给单个 client 配置 `binds` 时的默认监听地址数组 |
| `web_bind` | Web 监控监听地址，默认 `127.0.0.1:8080`；空字符串关闭 |
| `timeout` | 握手 / 建连超时秒数，默认 10 |
| `dns` | 可选。target 为域名时使用，配置格式与 cpp-socks5 相同 |

### 客户端

```json
{
  "tunnel-client": {
    "backlog": 20,
    "server": "服务器公网IP或域名:8443",
    "client_id": "laptop",
    "key": "该 client 在服务端 clients 中对应的密钥",
    "key_file": "",
    "timeout": 10
  }
}
```

| 字段 | 说明 |
|---|---|
| `backlog` | listen backlog |
| `server` | tunnel server 的 `host:port`，主机名会通过 DNS 解析 |
| `client_id` | 为空使用 v1 共享密钥；填写后使用 v2，并获取服务端配置的监听地址 |
| `key` / `key_file` | 该 client 的预共享密钥 |
| `timeout` | 握手 / 建连超时秒数，默认 10 |
| `dns` | 可选。server 为域名时使用 |
| `bind` | 仅 v1 兼容回退使用；v2 时由服务端 `binds` 下发，client 配置中无需填写 |

Windows client 直接使用同一份 JSON 配置，例如把 `config/client.conf` 放在 exe 旁边并运行：

```bat
cpp-tunnel-client.exe -c client.conf
```

> Windows client 只读取 `tunnel-client` 对象中的 `bind`、`server`、`client_id`、`key`、`key_file`、`timeout`；日志与 DNS 配置由 Windows 系统解析器处理。v2 模式下 `bind` 仅作为兼容回退。

### v1 / v2 兼容规则

- client 不配置 `client_id`：使用 v1 共享密钥，服务端必须配置非空 `key`；监听地址使用 client 的 `bind` 或默认 `127.0.0.1:1080`。
- client 配置 `client_id`：使用 v2，服务端必须在 `clients` 中找到同 ID，并使用该 ID 对应的密钥认证。
- v2 启动时，client 先建立一条 control 隧道，向 server 获取 `binds` 列表，再为每个地址创建监听器；监听地址不在 client 配置中指定。
- 同一个 `client_id` 可以被多台 client 同时使用；每台 client 根据自己的机器绑定同一组本地地址即可。
- 服务端同时配置 `key` 与 `clients` 时，新老 client 可共存。
- 不同 client 的密钥可以完全不同；替换某个 client 的密钥不会影响其他 client。
- `client_id` 在网络上明文传输，不是秘密；不要把它当作密码使用。

## Web 监控

server 默认在 `127.0.0.1:8080` 提供监控页面：

```text
http://127.0.0.1:8080/
```

- `/api/stats` 返回 JSON，页面每秒自动刷新；
- 展示每个连接：`client_id`、客户端 IP:端口、SOCKS5 目标地址、状态、协议版本、当前上行/下行 KB/s、累计上下行、连接时长；
- 同一 `client_id` 的多个 client 会以多行显示，可按客户端地址区分；
- 目标地址通过旁路解析 SOCKS5 CONNECT 请求获得，不改变转发数据；
- 如需远程访问，请通过 SSH 隧道或反向代理，不要把无认证的监控端口直接暴露到公网。

## 生成密钥

```bash
openssl rand -base64 32
```

把输出填入 client 与服务端对应条目的 `key`，或写入权限为 `600` 的文件并使用 `key_file`：

```bash
openssl rand -base64 32 > /etc/cpp-tunnel/laptop.key
chmod 600 /etc/cpp-tunnel/laptop.key
```

推荐每个 client 使用独立密钥；旧版共享密钥模式只需保证 client 与 server 的 `key` 相同。

请勿使用示例配置中的 `CHANGE_ME...`。

## 运行

服务器：

```bash
./cpp-socks5 -c /path/to/cpp-socks5.conf
./cpp-tunnel-server -c ../config/server.conf
```

用户电脑：

```bash
./cpp-tunnel-client -c ../config/client.conf
```

Windows：

```bat
cpp-tunnel-client.exe -c client.conf
```

浏览器安装 `proxy_omega`（或任意 SOCKS5 代理插件），配置为：

- 类型：SOCKS5
- 地址：`127.0.0.1`
- 端口：`1080`
- 如 `cpp-socks5` 配置了用户名/密码，在代理插件中填写相同凭据

## 安全建议

- 服务器防火墙只开放 tunnel 端口（默认 8443），禁止公网访问 `cpp-socks5` 的 1080。
- 推荐使用 `clients` + `client_id` 为每台设备配置独立密钥；撤销某台设备时只删除或替换其条目。
- 使用 `openssl rand -base64 32` 级别的高熵密钥，避免可猜测口令。
- 服务端下发的 client 监听地址建议使用 `127.0.0.1`，不要把本地 SOCKS5 入口暴露到局域网或公网。
- Web 监控默认只监听 `127.0.0.1`，且无认证；远程查看请使用 SSH 隧道/反向代理并加访问控制。
- `client_id` 是明文标识，会出现在握手中；不要用密码或敏感信息作为 ID。
- 本协议没有前向保密：PSK 泄漏后，历史密文可能被解密。对前向保密有要求时，需要在此基础上加入临时 ECDH。
- 本协议没有流量填充，不能隐藏连接时间、方向和大致流量大小。

## 测试

加密与协议单元测试：

```bash
cd src
make test
```

测试覆盖：

- SHA-256 / HMAC-SHA256 / HKDF-SHA256 标准向量；
- ChaCha20-Poly1305 RFC 8439 向量与篡改检测；
- 握手、双向认证、会话密钥一致性；
- v1 共享密钥与 v2 `client_id` 独立密钥；
- v1/v2 交叉版本拒绝、错误 client_id 拒绝；
- control 配置下发与多监听地址编解码；
- 多次加密记录的序列号与解密。

端到端验证方法：

1. 在服务器/本机运行 `cpp-socks5`（默认 1080）。
2. 启动 `cpp-tunnel-server`，`target` 指向 `127.0.0.1:1080`。
3. 启动 `cpp-tunnel-client`，`server` 指向 tunnel server。
4. 用浏览器代理插件或 `curl` 验证：

```bash
curl --socks5 127.0.0.1:1080 http://example.com/
```

## 已知限制

- 只支持 TCP CONNECT 语义；不支持 UDP ASSOCIATE、BIND，与 cpp-socks5 当前能力一致。
- 每条本地连接单独握手，没有多路复用；高并发短连接场景会增加握手开销。
- 不支持 TCP 半关闭。
- 同一个 `client_id` 可以多实例并发，但没有按 client 的连接数/流量配额；需要限流时可在系统层或后续版本增加。
- Web 监控没有登录认证；默认仅监听回环地址。
- 验证时发现部分 cpp-socks5 版本在“目标先关闭、源方向发送队列尚未排空”时会提前关闭会话，可能截断超大响应。这是上游关闭策略问题；cpp-tunnel 自身已通过 5 条并发 × 5 MiB 双向回环传输测试。若需要稳定下载超大文件，建议同时为 cpp-socks5 增加发送队列排空后再关闭的处理。

## License

MIT，见 [LICENSE](LICENSE)。