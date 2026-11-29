# cpp-tunnel

[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-c++11-red.svg)](https://en.cppreference.com/)
[![Tunnel](https://img.shields.io/badge/cpp--tbox-v1.18.0-blue.svg)](https://github.com/cpp-main/cpp-tbox)

[[中文]](README_CN.md)

## About

`cpp-tunnel` is an encrypted transport tunnel for [cpp-socks5](../cpp-socks5) and other TCP/UDP services. The client configures multiple local endpoints via `channels`; for each connection the server connects to the `remote` specified by the client:

```text
browser / app
      │ TCP / UDP
      ▼
cpp-tunnel-client (user machine, channels[].local)
      │ ChaCha20-Poly1305 encrypted tunnel
      ▼
cpp-tunnel-server (server, 0.0.0.0:8443)
      │ channels[].remote
      ▼
cpp-socks5 / other service (e.g. 127.0.0.1:1080)
      │
      ▼
target site
```

For example, map local `127.0.0.1:1080` to the server's `cpp-socks5` at `127.0.0.1:1080`, and optionally add UDP channels or other TCP services. The client does not parse SOCKS5; it forwards raw byte streams and UDP datagrams.

## Features

- Linux client/server built on `cpp-tbox v1.18.0`, following the same Module/Session style as cpp-socks5.
- Native Windows client using WinSock2, sharing the same protocol and crypto code.
- One encrypted tunnel and one upstream TCP connection per local TCP connection.
- Per-client independent keys via server `clients` + client `client_id` (protocol v2).
- The same `client_id` may be used by multiple concurrent clients; sessions are independent.
- The client opens a persistent presence connection at startup and reconnects every 3 seconds on failure, so idle clients still appear online.
- Client `channels` define multiple TCP/UDP entries with forward or reverse direction.
- Forward: client listens on `local`; server connects to `remote`.
- Reverse: server listens on `remote`; when a user connects, the client connects to local `local`.
- TCP: one encrypted tunnel per local TCP connection.
- UDP: one encrypted tunnel and server UDP socket per local UDP source endpoint.
- Server Web dashboard grouped by client_id with collapsible client sections.
- Backward-compatible shared-key mode (protocol v1) when `client_id` is omitted.
- ChaCha20-Poly1305 AEAD with independent keys per direction.
- Mutual HMAC-SHA256 authentication; the pre-shared key is never sent on the wire.
- Tamper/replay resistance and constant-time tag verification.
- `key` or `key_file` configuration; per-client credentials on the server.
- IPv4 and domain names for the tunnel server / upstream.
- No OpenSSL dependency. Windows links only `ws2_32` and `bcrypt`.

See [docs/protocol.md](docs/protocol.md) for the wire protocol.

## Project layout

```text
cpp-tunnel/
├── config/               client / server examples
├── docs/                 protocol document
├── src/
│   ├── app_client.cpp    Linux client entry
│   ├── app_server.cpp    Linux server entry
│   ├── client/           cpp-tbox client Module / Session
│   ├── server/           cpp-tbox server Module / Session
│   ├── common/           SHA-256/HMAC/HKDF/ChaCha20-Poly1305, handshake, records
│   ├── win32/            native Windows client
│   └── Makefile          Linux build
└── tests/
    └── crypto_test.cpp   RFC vectors, handshake and record tests
```

## Build

### 1. Build cpp-tbox v1.18.0

```bash
git clone https://gitee.com/cpp-master/cpp-tbox.git
cd cpp-tbox
STAGING_DIR=$HOME/.tbox make 3rd-party modules RELEASE=1
```

`cpp-tunnel` uses the `tbox_dns` module and requires cpp-tbox v1.18.0 or newer.

### 2. Linux client/server

```bash
cd cpp-tunnel/src
make TBOX_STAGING=$HOME/.tbox
```

Outputs `cpp-tunnel-client` and `cpp-tunnel-server`.

### 3. Windows client

cpp-tbox v1.18.0 is a Linux implementation, so the Windows client uses WinSock2 directly while reusing `src/common`.

MinGW-w64:

```bash
cd cpp-tunnel/src/win32
make
```

Requires `x86_64-w64-mingw32-g++`.

MSVC / Visual Studio:

```powershell
cmake -S src/win32 -B build-win -A x64
cmake --build build-win --config Release
```

## Configuration

### Server

For safety, bind `cpp-socks5` to loopback only, so it cannot be reached without going through the tunnel:

```json
{
  "socks5": {
    "bind": "127.0.0.1:1080"
  }
}
```

`cpp-tunnel-server`:

```json
{
  "tunnel-server": {
    "bind": "0.0.0.0:8443",
    "backlog": 20,
    "target": "",
    "key": "LEGACY_V1_KEY_OR_EMPTY",
    "key_file": "",
    "clients": [
      {"id": "laptop", "name": "Laptop", "key": "LAPTOP_INDEPENDENT_KEY"},
      {"id": "phone", "name": "Phone", "key_file": "/etc/cpp-tunnel/phone.key"}
    ],
    "web_bind": "127.0.0.1:8080",
    "web_username": "admin",
    "web_password": "CHANGE_ME_WEB_PASSWORD",
    "timeout": 10
  }
}
```

| Field | Description |
|---|---|
| `bind` | Tunnel listen address (default `0.0.0.0:8443`) |
| `backlog` | listen backlog |
| `target` | Legacy client fallback target; new clients send `channels[].remote`. Usually empty |
| `key` | Legacy v1 shared key; empty disables v1 |
| `key_file` | File containing the v1 key, whitespace stripped |
| `clients` | v2 client list; each item has `id`, optional `name`, and `key` or `key_file` |
| `web_bind` | Web monitor endpoint (default `127.0.0.1:8080`); empty disables |
| `web_username` | Web Basic Auth username (default `admin`) |
| `web_password` | Web Basic Auth password; non-empty enables login, empty disables auth |
| `blacklist_file` | JSON file used to persist the per-channel IP blacklist; empty keeps it in memory only. Relative paths resolve against the working directory (`/usr/local/etc` in the systemd unit) |
| `timeout` | Handshake / connect timeout in seconds |
| `dns` | Optional; used for legacy target or domain remote names |

> Use `"tbox.network": 1` in the log levels to suppress tbox's harmless non-blocking `connect()` `EINPROGRESS` warning while keeping network errors.

### Client

```json
{
  "tunnel-client": {
    "backlog": 20,
    "server": "SERVER_IP_OR_DOMAIN:8443",
    "client_id": "laptop",
    "key": "KEY_FOR_THIS_CLIENT_ID",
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

| Field | Description |
|---|---|
| `backlog` | TCP listen backlog |
| `server` | Tunnel server `host:port`; hostnames are resolved with DNS |
| `client_id` | Empty uses v1 shared key; non-empty uses v2 |
| `key` / `key_file` | Pre-shared key for this client |
| `timeout` | Handshake / connect timeout in seconds |
| `channels` | Local endpoint list; at least one |
| `channels[].name` | Channel name for logs/dashboard; auto-generated if omitted |
| `channels[].direction` | `forward` (default) or `reverse` |
| `channels[].proto` | `tcp` or `udp` |
| `channels[].local` | Forward: client listen endpoint; reverse: local target reachable from client |
| `channels[].remote` | Forward: destination the server connects to; reverse: server listen endpoint |
| `dns` | Optional; used when `server` is a domain |
| `bind` | Legacy fallback for a single TCP channel when `channels` is absent |

The Windows client accepts the same JSON file:

```bat
cpp-tunnel-client.exe -c client.conf
```

> The Windows client reads `server`, `client_id`, `key`, `key_file`, `timeout` and `channels` from the `tunnel-client` object. DNS and log sections are ignored; Windows uses the system resolver.

### Compatibility and channel behavior

- No `client_id`: v1 shared key; the server must have a non-empty `key`.
- With `client_id`: v2; the server must have a matching `clients` entry.
- Each data session sends an encrypted `Connect` request with channel name, proto and remote address; the server connects to that remote.
- At startup the client opens a persistent presence connection (requires `client_id`), sends a heartbeat every 10 seconds, reconnects every 3 seconds on failure, and carries no business traffic.
- The server marks a client offline after 30 seconds without a presence heartbeat, so half-open/abnormal disconnects do not leave stale online entries.
- Multiple clients may use the same `client_id` concurrently; each configures its own local channels.
- A server with both `key` and `clients` accepts old and new clients concurrently.
- TCP: one encrypted tunnel per local TCP connection.
- UDP: one encrypted tunnel and one server UDP socket per local UDP source address:port; replies are routed back to the exact source. Idle UDP flows are reclaimed after 60 seconds.
- `proto` supports `tcp` and `udp`.

### Forward and reverse channels

- `direction: "forward"`: client listens on `local`; when a local user connects, the tunnel server connects to `remote`.
- `direction: "reverse"`: client registers `remote` over its presence connection; the server binds that endpoint. When a user connects, the server asks the client over presence to connect its local `local` target, then a new encrypted data tunnel carries the traffic.
- For reverse channels, `remote` is the server listen endpoint and must be bindable/allowed by the server firewall.
- A client may mix forward and reverse channels.
- Reverse mode lets server-side users reach whatever the client's `local` target exposes; only run trusted clients.

## Web monitor

The server serves a dashboard on `http://127.0.0.1:8080/` by default. If `web_password` is non-empty, the browser prompts for Basic Auth using `web_username` (default `admin`).

- `/api/stats` returns JSON; the page refreshes once per second.
- The dashboard lists clients first, then groups each client by proxy type (Forward / Reverse), then by channel. An online client remains visible with zero active connections.
- The client group shows the IP address the client uses to connect to the server.
- Forward connection rows show the browser/application source address seen by the client.
- Reverse connection rows show the address/port of the user connecting to the server.
- Groups sessions by `client_id`; the displayed client name comes from server `clients[].name`.
- Inside each client, sessions are grouped by proxy type, then by channel. The channel header shows its remote target and TCP/UDP type.
- Reverse channels support a per-channel IP blacklist. Each reverse connection row has a “Block” button; blocking also disconnects that IP's current sessions. Entries are listed inside the channel and in the “Blacklist” panel at the top of the page, where they can be removed.
- Blacklist entries are keyed by `client_id` + channel and persist across restarts when `blacklist_file` is set. Forward channels are not covered because only the client can see the visitor IP.
- Connection rows show only: peer address, state, up/down rates, up/down totals, duration, and an action button for reverse rows.
- Sort connections by up/down/total rate, up/down/total bytes or duration, ascending or descending.
- Click a client or channel row to collapse/expand it; state survives refreshes.
- A persistent presence connection keeps an idle client visible as online.
- The remote target is `channels[].remote`; the tunnel only relays traffic and does not parse upper-layer protocols.
- The monitor uses Basic Auth when `web_password` is set. Keep it on loopback or put it behind an HTTPS reverse proxy.

## Key generation

```bash
openssl rand -base64 32
```

Use one key per client in the server `clients` entry and its client config, or put it in a `600` file and set `key_file`.

## Run

Server:

```bash
./cpp-socks5 -c /path/to/cpp-socks5.conf
./cpp-tunnel-server -c ../config/server.conf
```

Client:

```bash
./cpp-tunnel-client -c ../config/client.conf
```

Windows:

```bat
cpp-tunnel-client.exe -c client.conf
```

### systemd (Linux)

Client:

```bash
sudo install -m 0755 src/cpp-tunnel-client /usr/local/bin/cpp-tunnel-client
sudo install -d /usr/local/etc
sudo install -m 0600 config/client.conf /usr/local/etc/cpp-tunnel-client.conf   # edit server/key/channels first
sudo install -m 0644 deploy/systemd/cpp-tunnel-client.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cpp-tunnel-client
journalctl -u cpp-tunnel-client -f
```

Server:

```bash
sudo install -m 0755 src/cpp-tunnel-server /usr/local/bin/cpp-tunnel-server
sudo install -d /usr/local/etc
sudo install -m 0600 config/server.conf /usr/local/etc/cpp-tunnel-server.conf   # edit bind/clients/web_password first
sudo install -m 0644 deploy/systemd/cpp-tunnel-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cpp-tunnel-server
journalctl -u cpp-tunnel-server -f
```

Both units start after `network-online.target`. Enable a wait-online service on the host
(`NetworkManager-wait-online` or `systemd-networkd-wait-online`), otherwise that target does not wait for the network.
If a service binds ports below 1024 as a non-root user, add `User=` and `AmbientCapabilities=CAP_NET_BIND_SERVICE`
to its `[Service]` section.

Configure `proxy_omega` (or any SOCKS5 proxy add-on) in the browser:

- Type: SOCKS5
- Host: `127.0.0.1`
- Port: `1080`
- If `cpp-socks5` has username/password auth, enter the same credentials.

## Security notes

- Expose only the tunnel port (default 8443); never expose port 1080 publicly.
- Use per-client keys via `clients` + `client_id`; revoke one device by removing or replacing its entry.
- Use a high-entropy random key. Weak passphrases are vulnerable to offline guessing from handshake messages.
- `client_id` is visible on the wire; do not put secrets in it.
- Use loopback addresses for `channels[].local`.
- The Web monitor has no auth; keep it on loopback or protect it with a reverse proxy.
- The protocol has no forward secrecy: if the PSK leaks, recorded traffic may be decryptable. Add ephemeral ECDH if forward secrecy is required.
- Blacklists are per client + channel and match exact IPs. Multiple users behind one NAT share an IP, so blocking one can block others.
- There is no traffic padding; connection timing and approximate sizes remain observable.

## Tests

Crypto/protocol unit tests:

```bash
cd src
make test
```

They cover SHA-256/HMAC/HKDF RFC vectors, ChaCha20-Poly1305 RFC 8439 vectors and tamper detection, v1 and v2 handshake/auth/key agreement, cross-version rejection, wrong client ID rejection, Connect request encoding for TCP/UDP, and multi-record sequencing.

Manual end-to-end test:

```bash
# 1. cpp-socks5 on 127.0.0.1:1080
# 2. cpp-tunnel-server with clients
# 3. cpp-tunnel-client with a channel:
#    tcp local=127.0.0.1:1080 remote=127.0.0.1:1080
curl --socks5 127.0.0.1:1080 http://example.com/
```

## Limitations

- TCP supports full byte streams; UDP is mapped per local source endpoint and idle flows expire after 60 seconds.
- UDP multicast/scoped advanced semantics are not forwarded.
- One handshake per TCP connection or UDP source; no multiplexing.
- No TCP half-close.
- Multiple clients may share a `client_id`, but there are no per-client connection/bandwidth quotas.
- The Web monitor uses Basic Auth over plain HTTP; it binds loopback by default. Use an HTTPS reverse proxy for remote access.
- Some cpp-socks5 versions close a session before draining their send queue when the target closes first, which can truncate very large responses. This is an upstream close-policy issue.

## License

MIT, see [LICENSE](LICENSE).