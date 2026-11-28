# cpp-tunnel

[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Language](https://img.shields.io/badge/language-c++11-red.svg)](https://en.cppreference.com/)
[![Tunnel](https://img.shields.io/badge/cpp--tbox-v1.18.0-blue.svg)](https://github.com/cpp-main/cpp-tbox)

[[中文]](README_CN.md)

## About

`cpp-tunnel` is an encrypted transport tunnel for [cpp-socks5](../cpp-socks5). It transparently maps a local TCP endpoint on the user's machine to a `cpp-socks5` instance running on a server:

```text
browser / app
      │ SOCKS5
      ▼
cpp-tunnel-client (user machine, 127.0.0.1:1080)
      │ ChaCha20-Poly1305 encrypted tunnel
      ▼
cpp-tunnel-server (server, 0.0.0.0:8443)
      │ raw SOCKS5 byte stream
      ▼
cpp-socks5 (server loopback, 127.0.0.1:1080)
      │
      ▼
target site
```

The client never parses SOCKS5. It encrypts the raw TCP byte stream and the server replays it to the local `cpp-socks5`. SOCKS5 authentication, CONNECT handling and DNS resolution therefore behave exactly as they do locally.

## Features

- Linux client/server built on `cpp-tbox v1.18.0`, following the same Module/Session style as cpp-socks5.
- Native Windows client using WinSock2, sharing the same protocol and crypto code.
- One encrypted tunnel and one upstream TCP connection per local TCP connection.
- Per-client independent keys via server `clients` + client `client_id` (protocol v2).
- The same `client_id` may be used by multiple concurrent clients; sessions are independent.
- Client listen endpoints are configured on the server and support multiple host:port entries.
- Server Web dashboard: client_id, peer, SOCKS5 target, live up/down KB/s and totals.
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
    "target": "127.0.0.1:1080",
    "key": "LEGACY_SHARED_KEY_OR_EMPTY",
    "key_file": "",
    "clients": [
      {
        "id": "laptop",
        "key": "LAPTOP_INDEPENDENT_KEY",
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

| Field | Description |
|---|---|
| `bind` | Tunnel listen address (default `0.0.0.0:8443`) |
| `backlog` | listen backlog |
| `target` | Local `cpp-socks5` address (default `127.0.0.1:1080`) |
| `key` | Legacy v1 shared key; empty disables v1 |
| `key_file` | File containing the v1 key, whitespace stripped |
| `clients` | v2 client list; each item has `id`, `key`/`key_file`, optional `binds` |
| `binds` | Local listen endpoints pushed to this client; all are bound simultaneously |
| `client_binds` | Default pushed listen endpoints when an entry omits `binds` |
| `web_bind` | Web monitor endpoint (default `127.0.0.1:8080`); empty disables |
| `timeout` | Handshake / connect timeout in seconds |
| `dns` | Optional; used when `target` is a domain |

### Client

```json
{
  "tunnel-client": {
    "backlog": 20,
    "server": "SERVER_IP_OR_DOMAIN:8443",
    "client_id": "laptop",
    "key": "KEY_FOR_THIS_CLIENT_ID",
    "key_file": "",
    "timeout": 10
  }
}
```

| Field | Description |
|---|---|
| `backlog` | listen backlog |
| `server` | Tunnel server `host:port`; hostnames are resolved with DNS |
| `client_id` | Empty uses v1 shared key; non-empty uses v2 and fetches server-provided listen endpoints |
| `key` / `key_file` | Pre-shared key for this client |
| `timeout` | Handshake / connect timeout in seconds |
| `dns` | Optional; used when `server` is a domain |
| `bind` | Legacy v1 fallback only; for v2 the server `binds` are used |

The Windows client accepts the same JSON file:

```bat
cpp-tunnel-client.exe -c client.conf
```

> The Windows client reads `bind`, `server`, `client_id`, `key`, `key_file` and `timeout` from the `tunnel-client` object. DNS and log sections are ignored; Windows uses the system resolver. In v2 mode, `bind` is a compatibility fallback.

### v1 / v2 compatibility

- No `client_id`: v1 shared key; the server must have a non-empty `key`; the client uses its `bind` or `127.0.0.1:1080`.
- With `client_id`: v2; the server must have a matching `clients` entry.
- On v2 startup the client opens a control tunnel, fetches the server's `binds` list, then listens on every endpoint. Listen endpoints are not configured on the client.
- Multiple clients may use the same `client_id` concurrently, on different machines.
- A server with both `key` and `clients` accepts old and new clients concurrently.
- Clients can use completely different keys; removing one entry only revokes that client.
- `client_id` is sent in clear text and is not a secret. Do not use sensitive data as an ID.

## Web monitor

The server serves a dashboard on `http://127.0.0.1:8080/` by default:

- `/api/stats` returns JSON; the page refreshes once per second.
- Shows client_id, peer IP:port, SOCKS5 target, state, protocol version, live up/down KB/s, totals and duration.
- Multiple clients sharing one client_id appear as separate rows, distinguishable by peer address.
- Target addresses are extracted by passively inspecting SOCKS5 CONNECT requests; traffic is not modified.
- The monitor has no authentication. Keep it on loopback or put it behind an authenticated proxy.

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
- Use loopback addresses for server-pushed client binds.
- The Web monitor has no auth; keep it on loopback or protect it with a reverse proxy.
- The protocol has no forward secrecy: if the PSK leaks, recorded traffic may be decryptable. Add ephemeral ECDH if forward secrecy is required.
- There is no traffic padding; connection timing and approximate sizes remain observable.

## Tests

Crypto/protocol unit tests:

```bash
cd src
make test
```

They cover SHA-256/HMAC/HKDF RFC vectors, ChaCha20-Poly1305 RFC 8439 vectors and tamper detection, v1 and v2 handshake/auth/key agreement, cross-version rejection, wrong client ID rejection, control-config/multi-bind encoding, and multi-record sequencing.

Manual end-to-end test:

```bash
# 1. cpp-socks5 on 127.0.0.1:1080
# 2. cpp-tunnel-server, target=127.0.0.1:1080
# 3. cpp-tunnel-client, server=<tunnel-host>:8443
curl --socks5 127.0.0.1:1080 http://example.com/
```

## Limitations

- TCP CONNECT only; no UDP ASSOCIATE/BIND (same as cpp-socks5 today).
- One handshake per local connection; no multiplexing.
- No TCP half-close.
- Multiple clients may share a `client_id`, but there are no per-client connection/bandwidth quotas.
- The Web monitor has no authentication; it binds loopback by default.
- Some cpp-socks5 versions close a session before draining their send queue when the target closes first, which can truncate very large responses. This is an upstream close-policy issue; cpp-tunnel itself passed a 5 concurrent × 5 MiB bidirectional loopback test.

## License

MIT, see [LICENSE](LICENSE).