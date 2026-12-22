# Nilimap

**Nilimap** is a high-speed, two-phase, native [Nili](https://github.com/ibrahimnosql/nili) network scanner, deep protocol inspector, and hands-on networking lab — built as a RustScan/Nmap alternative for **authorized own-network inventory and protocol education**.

Zero external `curl`, zero C glue. Runs directly on nonblocking Linux `poll()` multiplexing + Nili's native `std.net`, `std.tls`, `std.http`, `std.json`, and `std.thread` modules.

> **Authorized Use Notice**: Nilimap is intended strictly for your own hosts, loopback interfaces, and explicitly authorized lab networks.

## Architecture

- **Phase 1 — Ultra-fast `poll()` Multiplexed Discovery** (`src/fast_poll.nili`): opens batches of up to 1024 `SOCK_NONBLOCK|SOCK_CLOEXEC` sockets and drives all TCP handshakes inside one monotonic `poll()` loop (`EINPROGRESS` → `POLLOUT` → `SO_ERROR`). Distinguishes `open`, `closed` (`ECONNREFUSED`), and `filtered` (timeout) with zero fd leaks.
- **Phase 2 — Deep Protocol Inspection on Open Ports Only** (`src/probes.nili`): runs concurrently via `std.thread.map` to collect:
  - Passive service banners (SSH, SMTP, FTP, IMAP, POP3, MySQL, VNC)
  - Active probes (Redis `PING`, Memcached `version`, HTTP `GET` with `Server`, `X-Powered-By`, HTML `<title>`, and security headers `HSTS`/`CSP`/`XFO`/`XCTO`)
  - Deep OpenSSL TLS/X.509 metadata (protocol version, cipher suite, X.509 Subject & Issuer, optional CA/hostname verification)
- **Targets & Presets** (`src/targets.nili`): IPv4 CIDR (`/16`–`/32`), ranges, comma lists, `--targets-file`, IPv4/IPv6 selection, and port presets (`web`, `db`, `infra`, `common`, `all`).
- **Reporting & Latency Stats** (`src/scanner.nili`): RTT `min`/`avg`/`p50`/`p95`/`max` + throughput (`ports/s`) across 5 formats: `table`, `json`, `csv`, `md`, and Nmap-style grepable (`grep`).
- **Inventory Drift Diff** (`src/diff.nili`): compares two JSON snapshots (`+ OPENED`, `- CLOSED`, `~ CHANGED`).
- **Protocol Lab** (`src/protocols.nili`): `nilimap learn [tcp|udp|dns|http|tls|ws|cidr|poll|all]`.

## Build & Test

```sh
make build
make test
```
