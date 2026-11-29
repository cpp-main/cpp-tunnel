# cpp-tunnel

[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-c++11-red.svg)](https://en.cppreference.com/)
[![Tunnel](https://img.shields.io/badge/cpp--tbox-v1.18.0-blue.svg)](https://github.com/cpp-main/cpp-tbox)

[[English]](README.md)

## 介绍

`cpp-tunnel` 是面向 [cpp-socks5](../cpp-socks5) 等服务的加密通信隧道。client 通过 `channels` 配置若干本地 TCP/UDP 入口，server 按每个连接指定的 `remote` 建立到服务器的目标连接：

```text
浏览器 / 应用
      │  TCP / UDP
      ▼
cpp-tunnel-client (用户电脑, channels[].local)
      │  ChaCha20-Poly1305 加密隧道
      ▼
cpp-tunnel-server (服务器, 0.0.0.0:8443)
      │  channels[].remote
      ▼
cpp-socks5 / 其它服务 (如 127.0.0.1:1080)
      │
      ▼
目标网站
```

例如把本地 `127.0.0.1:1080` 映射到服务器本机的 `cpp-socks5 127.0.0.1:1080`，同时可再配置 UDP 通道或其它 TCP 服务。client 不解析 SOCKS5，只透传字节流或 UDP 数据报。

## 功能

- Linux client、Linux server，基于 `cpp-tbox v1.18.0` 的 Module / Session 结构，风格与 cpp-socks5 一致。
- Windows client，原生 WinSock 实现，复用同一套协议与加密代码。
- 每条本地 TCP 连接对应一条独立加密隧道和一条上游 TCP 连接。
- 每个本地 UDP 源地址对应一条加密隧道和 server 端独立 UDP socket，保证回复能回到原源端口。
- client 通过 `channels` 配置多个 TCP/UDP 入口，支持正向代理与反向代理。
- 正向代理：client 监听 `local`，server 连接 `remote`。
- 反向代理：server 监听 `remote`，用户连接后 client 连接本地 `local`。
- 支持服务端为每个 client 配置独立密钥（`clients` + `client_id`，协议 v2）。
- 同一个 `client_id` 可被多台 client 同时使用；服务端按连接独立管理，不限制同 ID 并发。
- client 启动后立即建立常驻在线连接，断线自动重连；即使没有业务流量，Web 也能看到 client 在线。
- 服务端提供 Web 实时监控：按 `client_id` 分组、可收起/展开，展示通道、客户端地址、远端目标、上下行 KB/s、累计流量。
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
    "target": "",
    "key": "旧版 v1 共享密钥，可留空",
    "key_file": "",
    "clients": [
      {
        "id": "laptop",
        "name": "笔记本",
        "key": "laptop 独立密钥"
      },
      {
        "id": "phone",
        "name": "手机",
        "key_file": "/etc/cpp-tunnel/phone.key"
      }
    ],
    "web_bind": "127.0.0.1:8080",
    "web_username": "admin",
    "web_password": "CHANGE_ME_WEB_PASSWORD",
    "timeout": 10
  }
}
```

| 字段 | 说明 |
|---|---|
| `bind` | 隧道监听地址，默认 `0.0.0.0:8443` |
| `backlog` | listen backlog |
| `target` | 旧版客户端的兼容目标；新客户端从自己的 `channels[].remote` 指定，通常留空 |
| `key` | 旧版 v1 共享密钥；为空表示禁用 v1 |
| `key_file` | 保存 v1 密钥的文件，自动去除首尾空白 |
| `clients` | v2 client 列表；每项含 `id`、可选 `name`、`key` 或 `key_file` |
| `web_bind` | Web 监控监听地址，默认 `127.0.0.1:8080`；空字符串关闭 |
| `web_username` | Web Basic Auth 用户名，默认 `admin` |
| `web_password` | Web Basic Auth 密码；非空时启用登录，空表示不鉴权 |
| `blacklist_file` | 每通道 IP 黑名单的 JSON 持久化文件；为空时仅保存在内存。相对路径以工作目录为基准（systemd unit 为 `/usr/local/etc`） |
| `timeout` | 握手 / 建连超时秒数，默认 10 |
| `dns` | 可选。server 解析旧版 target 或域名 remote 时使用 |

> 日志配置中的 `"tbox.network": 1` 用于屏蔽 tbox 对非阻塞 `connect()` 返回 `EINPROGRESS` 的无害警告，同时保留 network 错误日志。

### 客户端

```json
{
  "tunnel-client": {
    "backlog": 20,
    "server": "服务器公网IP或域名:8443",
    "client_id": "laptop",
    "key": "该 client 在服务端 clients 中对应的密钥",
    "key_file": "",
    "timeout": 10,
    "channels": [
      {
        "name": "socks5",
        "direction": "forward",
        "proto": "tcp",
        "local": "127.0.0.1:1080",
        "remote": "127.0.0.1:1080"
      },
      {
        "name": "dns",
        "proto": "udp",
        "local": "127.0.0.1:5353",
        "remote": "8.8.8.8:53"
      }
    ]
  }
}
```

| 字段 | 说明 |
|---|---|
| `backlog` | TCP listen backlog |
| `server` | tunnel server 的 `host:port`，主机名会通过 DNS 解析 |
| `client_id` | 为空使用 v1 共享密钥；填写后使用 v2 |
| `key` / `key_file` | 该 client 的预共享密钥 |
| `timeout` | 握手 / 建连超时秒数，默认 10 |
| `channels` | 本地入口列表，至少一项；每项独立监听 |
| `channels[].name` | 通道名，用于日志和 Web 展示；缺省自动生成 |
| `channels[].direction` | `forward`（默认）或 `reverse` |
| `channels[].proto` | `tcp` 或 `udp` |
| `channels[].local` | 正向：client 监听地址；反向：client 本地目标地址 |
| `channels[].remote` | 正向：server 连接的目标；反向：server 监听地址 |
| `dns` | 可选。server 为域名时使用 |
| `bind` | 旧配置兼容，仅在没有 `channels` 时作为单 TCP 通道的本地地址 |

Windows client 直接使用同一份 JSON 配置，例如把 `config/client.conf` 放在 exe 旁边并运行：

```bat
cpp-tunnel-client.exe -c client.conf
```

> Windows client 读取 `tunnel-client` 对象中的 `server`、`client_id`、`key`、`key_file`、`timeout`、`channels`；日志与 DNS 配置由 Windows 系统解析器处理。

### 兼容规则

- client 不配置 `client_id`：使用 v1 共享密钥，服务端必须配置非空 `key`。
- client 配置 `client_id`：使用 v2，服务端必须在 `clients` 中找到同 ID。
- 每个数据会话在握手后发送 `Connect` 请求，携带 `channel`、`proto` 和 `remote`；server 按该请求连接目标。
- client 启动时建立一条常驻 presence 连接（需要 `client_id`），用于在线状态展示；每 10 秒发送心跳，断线后每 3 秒重连，不承载业务数据。
- server 30 秒未收到 presence 心跳即判定 client 离线，异常断开后 Web 不会长期显示 online。
- 同一个 `client_id` 可以被多台 client 同时使用；各 client 的 `channels.local` 可以按本机需要自由设置。
- 服务端同时配置 `key` 与 `clients` 时，新老 client 可共存。
- 不同 client 的密钥可以完全不同；替换某个 client 的密钥不会影响其他 client。
- `client_id` 在网络上明文传输，不是秘密；不要把它当作密码使用。

### TCP 与 UDP

- TCP 通道：每个本地 TCP 连接建立一条独立加密隧道，server 为它建立一条到 `remote` 的 TCP 连接。
- UDP 通道：按本地 UDP 源地址（IP:端口）建立独立加密隧道和 server 端 UDP socket；不同本地源互不干扰，回复准确回到原源端口。
- UDP 流空闲 60 秒后自动关闭；下一次数据报会重新建立。
- 当前 `proto` 支持 `tcp`、`udp`；其它值启动时报错。

### 正向与反向代理

- `direction: "forward"`：
  - client 监听 `local`；
  - 本地用户连接后，client 通过隧道让 server 连接 `remote`。
- `direction: "reverse"`：
  - client 通过 presence 连接把 `remote` 注册给 server；
  - server 绑定该地址与端口；
  - 用户连接 server 的 `remote` 后，server 通过 presence 通知 client；
  - client 连接本地 `local`，双方建立新的加密数据隧道双向转发。
- 反向代理的 `remote` 是 server 端监听地址，需确保 server 可绑定且防火墙放行。
- 同一个 client 可以同时配置正向和反向通道。
- 反向代理会让 server 用户访问 client `local` 可达的服务，请只运行可信 client。

## Web 监控

server 默认在 `127.0.0.1:8080` 提供监控页面：

```text
http://127.0.0.1:8080/
```

配置了非空 `web_password` 时，浏览器会弹出 Basic Auth 登录框，用户名为 `web_username`（默认 `admin`）。

- `/api/stats` 返回 JSON，页面每秒自动刷新；
- Web 先按 client 分组，每个 client 内再按代理类型（正向 / 反向）与通道分组；client 在线但没有业务连接时仍会显示 client 信息；
- client 组显示 client 连接 server 时的 IP 地址；
- 正向连接行显示浏览器/本地应用访问 client 时的源地址；
- 反向连接行显示用户连接 server 时的地址与端口；
- 展示按 `client_id` 分组的可折叠列表，client 名称来自 server `clients[].name`；
- client 组内先按代理类型，再按通道分组，通道标题显示通道名、远端目标与 TCP/UDP 类型；
- 反向通道支持按通道的 IP 黑名单：反向连接行提供“拉黑”按钮，拉黑会同时断开该 IP 的现有连接；通道内和页面顶部的“黑名单”面板都可查看并解除；
- 黑名单按 `client_id` + 通道名保存，配置 `blacklist_file` 后跨重启保留；正向通道不生效，因为服务器看不到访客真实 IP（只有 client 能看到）；
- 通道下的连接行只显示：客户端地址、状态、上下行速率、上下行总量、时长，以及反向连接行的操作按钮；
- 支持按上行/下行/总速率、上行/下行/总流量、时长排序，并可切换升序/降序；
- 点击 client 或通道标题可收起/展开，刷新时保留状态；
- client 无业务流量时，presence 连接仍会让该 client 显示为在线；
- 远端目标是 client `channels[].remote`；tunnel 只负责透明转发，不解析上层协议；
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

### systemd（Linux）

客户端：

```bash
sudo install -m 0755 src/cpp-tunnel-client /usr/local/bin/cpp-tunnel-client
sudo install -d /usr/local/etc
sudo install -m 0600 config/client.conf /usr/local/etc/cpp-tunnel-client.conf   # 先改好 server/key/channels
sudo install -m 0644 deploy/systemd/cpp-tunnel-client.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cpp-tunnel-client
journalctl -u cpp-tunnel-client -f
```

服务端：

```bash
sudo install -m 0755 src/cpp-tunnel-server /usr/local/bin/cpp-tunnel-server
sudo install -d /usr/local/etc
sudo install -m 0600 config/server.conf /usr/local/etc/cpp-tunnel-server.conf   # 先改好 bind/clients/web_password
sudo install -m 0644 deploy/systemd/cpp-tunnel-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cpp-tunnel-server
journalctl -u cpp-tunnel-server -f
```

两个 unit 都会在 `network-online.target` 之后启动。宿主机需要启用 wait-online 服务
（`NetworkManager-wait-online` 或 `systemd-networkd-wait-online`），否则该 target 不会真正等待网络。
如果以非 root 用户绑定 1024 以下端口，请在对应的 `[Service]` 中加 `User=` 与 `AmbientCapabilities=CAP_NET_BIND_SERVICE`。

浏览器安装 `proxy_omega`（或任意 SOCKS5 代理插件），配置为：

- 类型：SOCKS5
- 地址：`127.0.0.1`
- 端口：`1080`
- 如 `cpp-socks5` 配置了用户名/密码，在代理插件中填写相同凭据

## 安全建议

- 服务端防火墙只开放 tunnel 端口（默认 8443），禁止公网访问 `cpp-socks5` 的 1080。
- 推荐使用 `clients` + `client_id` 为每台设备配置独立密钥；撤销某台设备时只删除或替换其条目。
- 使用 `openssl rand -base64 32` 级别的高熵密钥，避免可猜测口令。
- `channels[].local` 建议使用 `127.0.0.1`，不要把本地代理入口暴露到局域网或公网。
- Web 监控默认只监听 `127.0.0.1`；`web_password` 非空时启用 Basic Auth，远程查看仍建议使用 SSH 隧道/反向代理。
- `client_id` 是明文标识，会出现在握手中；不要用密码或敏感信息作为 ID。
- 本协议没有前向保密：PSK 泄漏后，历史密文可能被解密。对前向保密有要求时，需要在此基础上加入临时 ECDH。
- 黑名单按 client + 通道、按精确 IP 生效；同一 NAT 后的多个用户共享 IP，拉黑其中一个可能影响其他用户。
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
- `Connect` 请求（TCP/UDP）编解码；
- 多次加密记录的序列号与解密。

端到端验证方法：

1. 在服务器上运行 `cpp-socks5`（仅监听 `127.0.0.1:1080`）。
2. 启动 `cpp-tunnel-server`，使用上文的 `clients` 配置。
3. 启动 `cpp-tunnel-client`，在 `channels` 中配置：
   - TCP：`local=127.0.0.1:1080, remote=127.0.0.1:1080`；
   - UDP：例如 `local=127.0.0.1:5353, remote=8.8.8.8:53`。
4. 浏览器代理插件指向 client 的 TCP 通道；UDP 应用直接访问对应 `local` 地址。

## 已知限制

- TCP 支持完整的双向字节流；UDP 按本地源地址分流，UDP 流空闲 60 秒后回收。
- 不支持 UDP 组播转发、UDP 多播加入等高级语义。
- 每条本地连接/每个 UDP 源单独握手，没有多路复用；高并发短连接场景会增加握手开销。
- 不支持 TCP 半关闭。
- 同一个 `client_id` 可以多实例并发，但没有按 client 的连接数/流量配额；需要限流时可在系统层或后续版本增加。
- Web 监控使用 Basic Auth，密码为明文 HTTP 传输；默认仅监听回环地址，远程访问请使用 HTTPS 反向代理。
- 验证时发现部分 cpp-socks5 版本在“目标先关闭、源方向发送队列尚未排空”时会提前关闭会话，可能截断超大响应。这是上游关闭策略问题；cpp-tunnel 自身已通过并发大流量回环测试。若需要稳定下载超大文件，建议同时为 cpp-socks5 增加发送队列排空后再关闭的处理。

## License

MIT，见 [LICENSE](LICENSE)。