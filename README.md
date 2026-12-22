# Nilimap

**Nilimap** is a fast, native [Nili](https://github.com/ibrahimnosql/nili) alternative to RustScan/Nmap focused on **authorized own-network inventory, batched TCP/UDP/TLS/HTTP inspection, snapshot drift detection, and hands-on network protocol education**.

Zero external `curl`, zero C glue — runs directly on Nili's native `std.net`, `std.tls`, `std.http`, `std.json`, and `std.thread` standard library.

> **Authorized Use Notice**: Nilimap is intended strictly for your own hosts, loopback interfaces, and explicitly authorized lab networks.

## Features

- **RustScan-style batched concurrent TCP engine** (`--batch-size`, `--timeout`, `--retries`, `--open-only`)
- **Target expansion**: single hosts, comma lists, IPv4 CIDR (`/16`–`/32`), IPv4 ranges (`127.0.0.1-4`), and `--targets-file`
- **Port presets**: `web`, `db`, `infra`, `common` (50+ services), `all` (`1-65535`), plus custom ranges (`22,80,8000-8010`)
- **Service & banner fingerprinting**: passive banner reading (`--banner`) + active HTTP `HEAD` / Redis `PING` probes (`--http-probe`)
- **UDP, TLS, DNS & HTTP probes**: dedicated `udp`, `tls` (verified OpenSSL chain/SNI), `dns`, and `http` subcommands
- **Multi-format reporting**: `table` (with `ports/s` throughput), `json`, `csv`, and `markdown` (`--out <file>`)
- **Inventory baseline diff**: `nilimap diff old.json new.json` flags opened, closed, and changed services
- **Interactive Protocol Lab**: `nilimap learn [tcp|udp|dns|http|tls|ws|cidr|all]` with ASCII handshake diagrams

## Architecture

```
src/targets.nili    # Host/CIDR/range expansion, target files & port presets
src/protocols.nili  # Protocol guides, IANA map, banner fingerprinting, active probes
src/scanner.nili    # Batched concurrent TCP/UDP scanner & table/JSON/CSV/MD reporters
src/diff.nili       # JSON snapshot baseline drift detector
src/main.nili       # CLI dispatch
tests/test_nilimap.sh # End-to-end loopback integration suite
```

## Build & Test

```sh
make build
make test
```
